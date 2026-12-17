"""Cross-replica store для enriched PATCH-dedup.

Контекст (2026-06-10): sre-ai-api крутится в 2 репликах, а
`_recent_enriched` в dedup.py — per-process dict. AM-вебхук балансится
между подами → ~50% промахов дедупа → дубль-POST critical-алерта с
повторным mention (прецедент: PreprodRestartsSpike 16:16 и 16:31).

Решение — состояние в Postgres (та же БД, что KG): UPSERT по key,
TTL сравнением first_ts. Postgres недоступен / таблица не накачена
миграцией → прозрачный fallback на старый in-memory dict (deduplication
хуже, чем была бы с PG, но не хуже текущего поведения; постинг не падает).

Sync-вызовы из async-кода: каждый запрос — короткий single-row UPSERT по
PK, на фоне HTTP-roundtrip'а к Discord это шум.

СЕКРЕТОВ В ТАБЛИЦЕ НЕТ (2026-08-08). Раньше тут лежала колонка
`webhook_url` с ПОЛНЫМ Discord webhook URL — а его хвост это токен, дающий
право постить в канал от имени бота. Любой read-only доступ к БД (реплика,
бэкап, дамп, сервис с грантом только на SELECT) превращался в право спама.
Колонка снесена миграцией 20260808_0200; хранить её было незачем: URL
резолвится ИСКЛЮЧИТЕЛЬНО из конфигурации — `settings.DISCORD_WEBHOOK_URL`
для enriched-канала и `_pick_webhook_url(team_owner, severity)`
(settings.DISCORD_TEAM_CHANNEL_MAP) для incident-канала, — снаружи он не
приходит. Оба PATCH-хелпера в service.py и так получают этот url
аргументом, а сохранённое значение использовали лишь как
`rec.get("webhook_url") or url`, т.е. дубликат того, что уже в руках.
Что остаётся в строке: msg_id (не секрет — сам по себе не даёт постить),
embed и debug-метки алерта.
"""

import logging
import time
from datetime import datetime, timezone
from typing import Any, cast, Dict, Optional

from sqlalchemy.orm import Mapped, deferred, mapped_column
from sqlalchemy import DateTime, Integer, String, JSON, and_, or_
from sqlalchemy.exc import IntegrityError

from app.database import Base
from . import dedup as _dedup_state
from .dedup import _dedup_lock

log = logging.getLogger(__name__)

# Один warning на процесс при уходе в fallback — иначе каждый алерт
# при лежащем PG зальёт лог.
_pg_warned = False

# TTL «claim без msg_id» — СВОЙ, много короче основного dedup-окна (30 мин).
# История: процесс, убитый SIGKILL-ом между claim() и save() (OOM в sre-ai-api
# — задокументированный сценарий), release() выполнить НЕ МОЖЕТ. Placeholder
# висел до конца основного окна, все реплики читали его как «кто-то уже
# постит» и молча пропускали дубль → critical-алерт не уходил в канал ВООБЩЕ.
# Теперь placeholder самоистекающий: старше этого порога = сирота, следующий
# fire перезахватывает claim, не дожидаясь конца окна. Порог держим заметно
# выше worst-case POST-а (Discord 429-retry: до 10s сна + сетевые таймауты),
# иначе живой, но медленный POST породит второй embed.
CLAIM_PLACEHOLDER_TTL_SECONDS = 120


def _sliding_enabled() -> bool:
    """DISCORD_CARD_SLIDING_WINDOW: окно от last_ts (см. config.py)."""
    try:
        from app.config import settings  # noqa: PLC0415 — lazy, как _pg_session

        return bool(getattr(settings, "DISCORD_CARD_SLIDING_WINDOW", False))
    except Exception:
        return False


def _resolved_edits_enabled() -> bool:
    try:
        from app.config import settings  # noqa: PLC0415

        return bool(getattr(settings, "DISCORD_RESOLVED_EDITS_CARD", False))
    except Exception:
        return False


def _max_age_sec() -> int:
    try:
        from app.config import settings  # noqa: PLC0415

        return max(60, int(getattr(settings, "DISCORD_CARD_MAX_AGE_SECONDS", 6 * 3600)))
    except Exception:
        return 6 * 3600


#: Маркер штормовой карточки в колонке severity (см. card_lifecycle):
#: janitor держит такие строки по last_ts + DISCORD_STORM_QUIET_SECONDS.
STORM_SEVERITY = "storm"
#: Сколько после quiet-окна строка стихшего шторма ждёт успешной финальной
#: правки карточки (ended), прежде чем purge удалит её без правки.
STORM_FINALIZE_GRACE_SECONDS = 6 * 3600


def storm_quiet_sec() -> int:
    try:
        from app.config import settings  # noqa: PLC0415

        return max(60, int(getattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800)))
    except Exception:
        return 1800


def is_fresh(first_ts: float, last_ts: Optional[float], ttl_sec: int, now: float) -> bool:
    """Запись ещё в окне дедупа?

    Флаг выключен — прежняя семантика: окно якорится на first_ts.

    Флаг включён — окно скользит от last_ts (последнего срабатывания): алерт,
    флапающий каждые 10 минут час подряд, правит ОДНУ карточку, а не постит
    новую каждые 30 минут (замер 17.12: 264 карточки за месяц повторяли
    предыдущую с тем же заголовком в пределах часа). Потолок —
    DISCORD_CARD_MAX_AGE_SECONDS от first_ts.
    """
    if not _sliding_enabled():
        return first_ts >= now - ttl_sec
    anchor = last_ts if last_ts is not None else first_ts
    return anchor >= now - ttl_sec and first_ts >= now - _max_age_sec()


def _is_orphan_claim(msg_id: Optional[str], first_ts: float, now: float) -> bool:
    """True — это placeholder (claim без msg_id), провисевший дольше своего TTL.

    Финализированную запись (непустой msg_id) не трогает никогда: её окно
    живёт полный ttl_sec, как и раньше.
    """
    return not msg_id and (now - first_ts) > CLAIM_PLACEHOLDER_TTL_SECONDS


class DiscordDedupEntry(Base):
    """Строка PATCH-dedup: один Discord-message на content-key в TTL-окне."""

    __tablename__ = "discord_dedup"

    key: Mapped[str] = mapped_column(String(40), primary_key=True)  # sha1 hex от _compute_enriched_key
    msg_id: Mapped[str] = mapped_column(String(32), nullable=False)
    # webhook_url тут БЫЛ и снесён миграцией 20260808_0200 — см. докстринг
    # модуля. Не возвращать: PATCH-URL резолвится из настроек в рантайме.
    embed: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    first_ts: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    last_ts: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    # Debug-видимость: что за алерт скрывается за sha1-ключом.
    alertname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    namespace: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    service: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    # Состояние жизненного цикла карточки (resolved_at, штормовые счётчики).
    # Миграция 20261217_0100. deferred: обычные SELECT-ы hot-path колонку не
    # читают, поэтому образ, выкаченный РАНЬШЕ миграции, не ломает дедуп
    # (без deferred каждый db.get упал бы на отсутствующей колонке и весь
    # дедуп ушёл бы в in-memory fallback). Читают её только флаговые пути.
    meta: Mapped[Optional[Any]] = deferred(mapped_column(JSON, nullable=True))


def _to_dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)


def _to_ts(dt: datetime) -> float:
    return dt.replace(tzinfo=timezone.utc).timestamp()


def _row_to_dict(row: DiscordDedupEntry) -> Dict[str, Any]:
    return {
        "msg_id": row.msg_id,
        "embed": row.embed,
        # cast: на инстансе ORM-атрибуты — datetime; стабы SQLAlchemy после
        # bump'а (kubernetes/starlette deps, 2026-06-16) стали инферить их
        # как Column[datetime] → mypy arg-type. Рантайм-тип корректен.
        "first_ts": _to_ts(cast(datetime, row.first_ts)),
        "last_ts": _to_ts(cast(datetime, row.last_ts)),
        "count": row.count,
    }


def _pg_session():
    from app.database import SessionLocal  # noqa: PLC0415 — lazy, тесты без PG

    return SessionLocal()


def _fallback(e: Exception) -> None:
    global _pg_warned
    if not _pg_warned:
        log.warning("dedup_store.pg_unavailable_fallback_memory", exc_info=e)
        _pg_warned = True


def get_fresh(key: str, ttl_sec: int, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Вернуть запись, если она в TTL-окне; stale-записи невидимы.

    Hot-path (enriched + incident alert, бюджет <500ms): ЧИСТЫЙ single-row
    SELECT, без write-amplification. Раньше тут на каждый запрос гонялся
    full-scan `DELETE ... first_ts < cutoff` + commit() (Infra H4) — purge
    вынесен в `purge_stale`, который дёргает beat (см. app/workers/tasks.py
    `discord-dedup-purge`). Свежесть всё равно проверяется по first_ts ниже,
    так что stale-строка до прихода janitor-а остаётся невидимой.
    """
    now = now or time.time()
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key)
            if row is None:
                return None
            # stale-строка (ещё не вычищенная purge_stale) невидима:
            # сверяем окно, как и в in-memory fallback ниже.
            if not is_fresh(
                _to_ts(cast(datetime, row.first_ts)),
                _to_ts(cast(datetime, row.last_ts)) if row.last_ts else None,
                ttl_sec, now,
            ):
                return None
            return _row_to_dict(row)
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            rec = _dedup_state._recent_enriched.get(key)
            if rec is None or not is_fresh(
                float(rec.get("first_ts", 0)), rec.get("last_ts"), ttl_sec, now,
            ):
                return None
            return dict(rec)


def claim(
    key: str,
    ttl_sec: int,
    now: Optional[float] = None,
    *,
    alertname: Optional[str] = None,
    namespace: Optional[str] = None,
    service: Optional[str] = None,
    severity: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Атомарно заклеймить ключ ПЕРЕД POST-ом (закрывает TOCTOU двух реплик).

    Старый цикл get_fresh → POST → save оставлял окно на длину HTTP-roundtrip:
    обе реплики промахивались и обе постили (дубль-@here). Здесь ключ
    резервируется placeholder-строкой (msg_id="") ДО POST-а; атомарность даёт
    PK-конфликт INSERT-а.

    Возвращает:
      - None — claim наш: caller делает POST, затем save() (финализация с
        реальным msg_id) либо release() при неудаче POST-а;
      - dict с непустым msg_id — сообщение уже есть: caller PATCH-ит;
      - dict с пустым msg_id — другая реплика mid-post (или legacy-POST без
        msg_id): caller молча пропускает дубль. Такой placeholder живёт
        только CLAIM_PLACEHOLDER_TTL_SECONDS: если реплика умерла, не успев
        ни save(), ни release() (SIGKILL/OOM), следующий fire перезахватит
        ключ, а не будет ждать конца 30-минутного окна.
    """
    now = now or time.time()
    # Быстрый путь: свежая запись уже есть (и это же — совместимость с
    # тестами, подменяющими get_fresh).
    existing = get_fresh(key, ttl_sec=ttl_sec, now=now)
    if existing is not None and not _is_orphan_claim(
        existing.get("msg_id"), float(existing.get("first_ts") or 0.0), now
    ):
        return existing
    # Осиротевший placeholder проваливается ниже: INSERT упрётся в PK, и
    # ветка IntegrityError переклеймит ключ под нас.
    try:
        with _pg_session() as db:
            row = DiscordDedupEntry(
                key=key,
                msg_id="",           # placeholder до финализации save()
                embed=None,
                first_ts=_to_dt(now),
                last_ts=_to_dt(now),
                count=1,
                alertname=alertname,
                namespace=namespace,
                service=service,
                severity=severity,
            )
            db.add(row)
            try:
                db.commit()
                return None  # claim наш
            except IntegrityError:
                # Проиграли гонку INSERT-а либо лежит stale-строка.
                db.rollback()
                locked = db.get(DiscordDedupEntry, key, with_for_update=True)
                if locked is None:
                    # Строку выпилил janitor между конфликтом и SELECT —
                    # окно микроскопическое; ведём себя как при свободном
                    # ключе (старое поведение = POST).
                    return None
                locked_first_ts = _to_ts(cast(datetime, locked.first_ts))
                locked_last_ts = (
                    _to_ts(cast(datetime, locked.last_ts)) if locked.last_ts else None
                )
                if is_fresh(locked_first_ts, locked_last_ts, ttl_sec, now) and not _is_orphan_claim(
                    locked.msg_id, locked_first_ts, now
                ):
                    return _row_to_dict(locked)
                # Stale-строка ЛИБО осиротевший placeholder (реплика умерла
                # между claim и save): переклеймливаем окно под себя.
                locked.msg_id = ""
                locked.embed = None
                locked.first_ts = _to_dt(now)
                locked.last_ts = _to_dt(now)
                locked.count = 1
                locked.alertname = alertname
                locked.namespace = namespace
                locked.service = service
                locked.severity = severity
                db.commit()
                return None
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            rec = _dedup_state._recent_enriched.get(key)
            if (
                rec is not None
                and is_fresh(float(rec.get("first_ts", 0)), rec.get("last_ts"), ttl_sec, now)
                # Осиротевший placeholder (процесс умер до save/release) —
                # не «чужой mid-post», а мусор: перезахватываем.
                and not _is_orphan_claim(
                    rec.get("msg_id"), float(rec.get("first_ts") or 0.0), now
                )
            ):
                return dict(rec)
            # Свободно/протухло — клеймим placeholder-ом (под локом = атомарно
            # в рамках процесса; cross-replica гарантии без PG нет, как и
            # раньше у fallback-пути).
            _dedup_state._recent_enriched[key] = {
                "msg_id": "",
                "first_ts": now,
                "last_ts": now,
                "count": 1,
                "embed": None,
                "alertname": alertname,
                "namespace": namespace,
                "service": service,
                "severity": severity,
            }
            return None


def release(key: str) -> None:
    """Снять незавершённый claim (POST упал) — освободить ключ.

    Удаляет ТОЛЬКО placeholder (msg_id="") — финализированную запись с
    реальным msg_id не трогаем.
    """
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key, with_for_update=True)
            if row is not None and not row.msg_id:
                db.delete(row)
                db.commit()
            return
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            rec = _dedup_state._recent_enriched.get(key)
            if rec is not None and not rec.get("msg_id"):
                del _dedup_state._recent_enriched[key]


def purge_stale(ttl_sec: int, now: Optional[float] = None) -> int:
    """Удалить stale-строки (first_ts < now-ttl) одним DELETE. Janitor.

    Вынесено из get_fresh (hot-path), дёргается beat-задачей
    `discord-dedup-purge` (app/workers/tasks.py). Возвращает число
    удалённых строк. PG недоступен → чистим in-memory fallback-кэш.
    """
    now = now or time.time()
    cutoff = _to_dt(now - ttl_sec)
    try:
        with _pg_session() as db:
            if _resolved_edits_enabled():
                # Resolve правит исходную карточку: строка нужна, пока
                # карточка может погаснуть, — до потолка жизни карточки.
                # Свежесть для PATCH-а повторов по-прежнему решает is_fresh.
                card_stale = DiscordDedupEntry.first_ts < _to_dt(now - _max_age_sec())
            elif _sliding_enabled():
                # Скользящее окно: строка жива, пока свежий last_ts и не
                # превышен потолок жизни карточки.
                card_stale = or_(
                    DiscordDedupEntry.last_ts < cutoff,
                    DiscordDedupEntry.first_ts < _to_dt(now - _max_age_sec()),
                )
            else:
                card_stale = DiscordDedupEntry.first_ts < cutoff
            # Штормовая карточка живёт, пока шторм не стих: её окно — от
            # last_ts на DISCORD_STORM_QUIET_SECONDS, независимо от флага
            # скользящего окна обычных карточек.
            is_storm = DiscordDedupEntry.severity == STORM_SEVERITY
            stale = or_(
                and_(or_(DiscordDedupEntry.severity.is_(None), ~is_storm), card_stale),
                # Стихший шторм сначала финализирует finalize_quiet_storms
                # (карточка → ended) и сам удаляет строку; здесь — только
                # страховка для строк, чью карточку так и не удалось поправить.
                and_(is_storm, DiscordDedupEntry.last_ts
                     < _to_dt(now - storm_quiet_sec() - STORM_FINALIZE_GRACE_SECONDS)),
            )
            deleted = (
                db.query(DiscordDedupEntry)
                .filter(stale)
                .delete(synchronize_session=False)
            )
            db.commit()
            return int(deleted or 0)
    except Exception as e:
        _fallback(e)
        removed = 0
        with _dedup_lock:
            stale_keys = [
                k
                for k, rec in _dedup_state._recent_enriched.items()
                if not is_fresh(float(rec.get("first_ts", 0)), rec.get("last_ts"), ttl_sec, now)
            ]
            for k in stale_keys:
                del _dedup_state._recent_enriched[k]
                removed += 1
        return removed


def bump(key: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """count++ и last_ts=now атомарно; вернуть обновлённую запись.

    None — запись исчезла между get_fresh и bump (purge/race): caller
    делает обычный POST.
    """
    now = now or time.time()
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key, with_for_update=True)
            if row is None:
                return None
            row.count = (row.count or 1) + 1
            row.last_ts = _to_dt(now)
            db.commit()
            return _row_to_dict(row)
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            rec = _dedup_state._recent_enriched.get(key)
            if rec is None:
                return None
            rec["count"] = rec.get("count", 1) + 1
            rec["last_ts"] = now
            return dict(rec)


def update_embed(key: str, embed: Dict[str, Any]) -> None:
    """Обновить закешированный embed после успешного PATCH (footer-история)."""
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key)
            if row is not None:
                row.embed = embed
                db.commit()
            return
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            if key in _dedup_state._recent_enriched:
                _dedup_state._recent_enriched[key]["embed"] = embed


def save(
    key: str,
    *,
    msg_id: str,
    embed: Optional[Dict[str, Any]],
    alertname: Optional[str] = None,
    namespace: Optional[str] = None,
    service: Optional[str] = None,
    severity: Optional[str] = None,
    now: Optional[float] = None,
) -> None:
    """Зафиксировать свежий POST. UPSERT: stale-строка с тем же ключом
    перезаписывается с count=1 (это новое окно, не recurrence).

    Параметра `webhook_url` НЕТ намеренно — сигнатура закрывает дорогу
    обратно к хранению токена (см. докстринг модуля). Caller, которому нужен
    PATCH-endpoint, резолвит URL из настроек в момент PATCH-а.
    """
    now = now or time.time()
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key)
            if row is None:
                row = DiscordDedupEntry(key=key)
                db.add(row)
            row.msg_id = msg_id
            row.embed = embed
            row.first_ts = _to_dt(now)
            row.last_ts = _to_dt(now)
            row.count = 1
            row.alertname = alertname
            row.namespace = namespace
            row.service = service
            row.severity = severity
            db.commit()
            return
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            _dedup_state._recent_enriched[key] = {
                "msg_id": msg_id,
                "first_ts": now,
                "last_ts": now,
                "count": 1,
                "embed": embed,
                "alertname": alertname,
                "namespace": namespace,
                "service": service,
                "severity": severity,
            }


def replace_msg_id(key: str, msg_id: str, embed: Optional[Dict[str, Any]] = None) -> None:
    """Сообщение карточки удалено в Discord (PATCH → 404): повтор запостили
    заново — переносим запись на новый msg_id, НЕ сбрасывая count/first_ts
    (в отличие от save(): это та же карточка, а не новое окно).
    """
    try:
        with _pg_session() as db:
            row = db.get(DiscordDedupEntry, key, with_for_update=True)
            if row is not None:
                row.msg_id = msg_id
                if embed is not None:
                    row.embed = embed
                db.commit()
            return
    except Exception as e:
        _fallback(e)
        with _dedup_lock:
            rec = _dedup_state._recent_enriched.get(key)
            if rec is not None:
                rec["msg_id"] = msg_id
                if embed is not None:
                    rec["embed"] = embed
