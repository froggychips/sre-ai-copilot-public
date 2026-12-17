"""Жизненный цикл карточки Discord: правка при resolve и штормовая карточка.

Две вещи, обе за флагами (см. config.py, раздел «Жизненный цикл карточки»):

1. **Resolve правит исходную карточку** (DISCORD_RESOLVED_EDITS_CARD). Карточку
   ищем по тому же ключу PATCH-дедупа, под которым её запостил
   `send_enriched_alert` (`_compute_enriched_key`). Нашли — PATCH: зелёный
   цвет, «✅ resolved» в заголовке, время конца и длительность в футере.
   Не нашли (окно истекло, multi-namespace группа, PATCH → 404) — прежнее
   поведение: отдельный notice, и только для critical.

2. **Корреляция шторма** (DISCORD_STORM_ENABLED). 30.11.2026 шторм NATS пришёл
   в канал потоком ~120 карточек (51 NatsJetStreamStreamsLost, 36
   NatsClientConnectionsDropped, 22 NatsConsumerStuck и др.) вместо одного
   инцидента. Здесь: алерты одного семейства (префикс alertname) в одной
   env-группе считаются в скользящем окне Redis; при пороге различных целей
   шторм активен, и группы семейства не постят своих карточек — их алерты
   дописываются в ОДНУ штормовую карточку (счётчики по alertname, цели,
   горят/погасли, первое и последнее срабатывание). Агрегаты вида
   ProdAlertSurge при активном шторме той же env-группы тоже складываются
   в неё.

Параллельной модели нет: штормовая карточка — строка той же таблицы
`discord_dedup` (msg_id/embed/first_ts/last_ts/count), структурированное
состояние — в колонке `meta` (миграция 20261217_0100). Пер-сервисные
инциденты kg_incidents открываются как раньше (их правила не трогаем);
шторм — уровень карточки над ними.

Разделение по процессам (инцидент 31.10.2026: sync IO в event loop API
положил API на 30 минут):

  * API (async): только async Redis (счёт окна, маркер активного шторма) и
    постановка Celery-задачи через `asyncio.to_thread(apply_async)`;
  * воркер (sync): БД (строка карточки под `SELECT … FOR UPDATE` —
    конкурентные обновления одного шторма сериализуются, ни одно не
    теряется), HTTP к Discord с учётом 429.

Отказы: Redis недоступен — шторм не детектируется, карточки идут как
раньше (fail-open: лучше лишние карточки, чем потерянный алерт). Сбой
задачи — Celery повторяет её; при окончательном сбое алерт остаётся в
kg_alerts.
"""
from __future__ import annotations

import asyncio
import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import structlog

from app.config import settings

log = structlog.get_logger("discord.card_lifecycle")

_REDIS_TIMEOUT_SEC = 2.0
_STORM_PREFIX = "copilot:storm:"
#: Сколько целей держим в meta и показываем в карточке (лимиты embed-а).
_MAX_TARGETS = 200
_SHOW_TARGETS = 25
_ENV_PREFIXES = ("prod", "preprod", "preupdate", "squad", "dev")
#: Метки, по которым различаются цели внутри семейства: поток/консьюмер NATS,
#: под, statefulset, инстанс. Первая непустая — объект алерта.
_TARGET_LABELS = (
    "stream_name", "consumer_name", "pod", "statefulset", "deployment",
    "job_name", "instance",
)

_COLOR_STORM = 0xE53935
_COLOR_STORM_QUIET = 0x9E9E9E
_COLOR_RESOLVED = 0x3BA55D

_client: Any = None


# ── общие помощники ─────────────────────────────────────────────────────────


def _csv(raw: Any) -> List[str]:
    return [p.strip() for p in str(raw or "").split(",") if p.strip()]


def storm_enabled() -> bool:
    return bool(getattr(settings, "DISCORD_STORM_ENABLED", False))


def resolved_edits_enabled() -> bool:
    return bool(getattr(settings, "DISCORD_RESOLVED_EDITS_CARD", False))


def storm_family(alertname: Optional[str]) -> Optional[str]:
    """Семейство алерта — самый длинный подходящий префикс из
    DISCORD_STORM_FAMILIES. Нет совпадения — алерт в корреляции не участвует.
    """
    if not alertname:
        return None
    best: Optional[str] = None
    for prefix in _csv(getattr(settings, "DISCORD_STORM_FAMILIES", "")):
        if alertname.startswith(prefix) and (best is None or len(prefix) > len(best)):
            best = prefix
    return best


def is_meta_alert(alertname: Optional[str]) -> bool:
    return bool(alertname) and alertname in _csv(
        getattr(settings, "DISCORD_STORM_META_ALERTS", "")
    )


def env_scope(namespace: Optional[str]) -> str:
    """Env-группа: все prod-islandN и prod-shared — один шторм `prod`."""
    ns = namespace or ""
    for p in _ENV_PREFIXES:
        if ns == p or ns.startswith(p + "-"):
            return p
    return ns or "cluster"


def storm_target(labels: Dict[str, Any], namespace: Optional[str]) -> str:
    """Цель алерта внутри семейства: `alertname|namespace|объект`."""
    lb = labels or {}
    obj = next((str(lb[k]) for k in _TARGET_LABELS if lb.get(k)), "-")
    return f"{lb.get('alertname') or '-'}|{namespace or lb.get('namespace') or '-'}|{obj}"


def storm_card_key(family: str, scope: str) -> str:
    """Ключ строки discord_dedup штормовой карточки (sha1, как у прочих)."""
    raw = f"storm|{family}|{scope}".encode("utf-8")
    return hashlib.sha1(raw, usedforsecurity=False).hexdigest()  # nosec B324 — dedup-key


def _window_sec() -> int:
    return max(60, int(getattr(settings, "DISCORD_STORM_WINDOW_SECONDS", 900) or 900))


def _threshold() -> int:
    return max(2, int(getattr(settings, "DISCORD_STORM_THRESHOLD", 5) or 5))


def _quiet_sec() -> int:
    return max(60, int(getattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800) or 1800))


def storm_item(incident: Any, *, resolved: bool = False, now: Optional[float] = None) -> Dict[str, Any]:
    """Алерт → компактная запись для штормовой задачи (JSON-сериализуемая)."""
    labels = dict(getattr(incident, "labels", None) or {})
    ns = getattr(incident, "namespace", None) or labels.get("namespace")
    return {
        "alertname": labels.get("alertname") or "unknown",
        "namespace": ns,
        "target": storm_target(labels, ns),
        "severity": (getattr(incident, "severity", None) or "unknown").lower(),
        "status": "resolved" if resolved else "firing",
        "ts": float(now or time.time()),
    }


# ── API-сторона (async) ─────────────────────────────────────────────────────


def _redis() -> Any:
    """Async-клиент Redis (lazy). Синхронный redis-py в API блокировал бы loop."""
    global _client
    if _client is None:
        from redis import asyncio as aioredis  # noqa: PLC0415

        _client = aioredis.from_url(
            settings.REDIS_URL,
            socket_timeout=_REDIS_TIMEOUT_SEC,
            socket_connect_timeout=_REDIS_TIMEOUT_SEC,
        )
    return _client


def _zset_key(family: str, scope: str) -> str:
    return f"{_STORM_PREFIX}win:{family}:{scope}"


def _active_key(family: str, scope: str) -> str:
    return f"{_STORM_PREFIX}active:{family}:{scope}"


async def _observe(family: str, scope: str, targets: Iterable[str], now: float) -> bool:
    """Учесть цели в окне; True — шторм активен (был или только что начался)."""
    r = _redis()
    zkey, akey = _zset_key(family, scope), _active_key(family, scope)
    window = _window_sec()
    pipe = r.pipeline(transaction=True)
    mapping = {t: now for t in targets}
    if mapping:
        pipe.zadd(zkey, mapping)
    pipe.zremrangebyscore(zkey, "-inf", now - window)
    pipe.zcard(zkey)
    pipe.expire(zkey, window * 2)
    pipe.exists(akey)
    res = await asyncio.wait_for(pipe.execute(), timeout=_REDIS_TIMEOUT_SEC)
    count, active = int(res[-3]), bool(res[-1])
    if not active and count >= _threshold():
        await asyncio.wait_for(r.set(akey, str(now), nx=True, ex=_quiet_sec()), timeout=_REDIS_TIMEOUT_SEC)
        log.info("storm.started", family=family, scope=scope, targets=count)
        active = True
    if active:
        # Каждое новое срабатывание продлевает шторм на quiet-окно.
        await asyncio.wait_for(r.expire(akey, _quiet_sec()), timeout=_REDIS_TIMEOUT_SEC)
    return active


async def storm_absorb(alertname: str, incidents: List[Any]) -> Optional[Tuple[str, str]]:
    """Решение для firing-группы: (family, scope) — группа уходит в штормовую
    карточку, None — постится как обычно.

    Наружу не бросает; Redis недоступен — None (карточки как раньше).
    """
    if not storm_enabled() or not incidents:
        return None
    head = incidents[0]
    scope = env_scope(getattr(head, "namespace", None) or (head.labels or {}).get("namespace"))
    now = time.time()
    try:
        family = storm_family(alertname)
        if family is not None:
            targets = [
                storm_target(i.labels or {}, getattr(i, "namespace", None)) for i in incidents
            ]
            if await _observe(family, scope, targets, now):
                return family, scope
            return None
        if is_meta_alert(alertname):
            # Агрегат (ProdAlertSurge и т. п.) — в активный шторм своей группы.
            for fam in _csv(getattr(settings, "DISCORD_STORM_FAMILIES", "")):
                ok = await asyncio.wait_for(
                    _redis().exists(_active_key(fam, scope)), timeout=_REDIS_TIMEOUT_SEC,
                )
                if ok:
                    return fam, scope
    except Exception as e:
        log.warning("storm.observe_failed", alertname=alertname, error=type(e).__name__)
    return None


async def storm_active_for(alertname: str, namespace: Optional[str]) -> Optional[Tuple[str, str]]:
    """Для resolved-алерта: идёт ли шторм его семейства (без учёта в окне)."""
    if not storm_enabled():
        return None
    family = storm_family(alertname)
    if family is None:
        return None
    scope = env_scope(namespace)
    try:
        ok = await asyncio.wait_for(
            _redis().exists(_active_key(family, scope)), timeout=_REDIS_TIMEOUT_SEC,
        )
    except Exception as e:
        log.debug("storm.active_check_failed", error=type(e).__name__)
        return None
    return (family, scope) if ok else None


def _apply_storm_async(family: str, scope: str, items: List[Dict[str, Any]]) -> None:
    from app.workers.tasks import discord_storm_card_task  # noqa: PLC0415

    discord_storm_card_task.apply_async(args=[family, scope, items])


async def enqueue_storm_update(family: str, scope: str, items: List[Dict[str, Any]]) -> bool:
    """Поставить обновление штормовой карточки в Celery. False — не поставили."""
    try:
        await asyncio.to_thread(_apply_storm_async, family, scope, items)
        return True
    except Exception as e:
        log.warning("storm.enqueue_failed", family=family, scope=scope, error=type(e).__name__)
        return False


def _apply_resolve_async(params: Dict[str, Any]) -> None:
    from app.workers.tasks import discord_card_resolve_task  # noqa: PLC0415

    discord_card_resolve_task.apply_async(kwargs=params)


async def enqueue_resolve_edit(
    *,
    alertname: str,
    namespace: Optional[str],
    service: Optional[str],
    severity: str,
    duration_min: Optional[int],
) -> bool:
    """Поставить правку карточки по resolve в Celery."""
    params = {
        "alertname": alertname,
        "namespace": namespace,
        "service": service,
        "severity": (severity or "unknown").lower(),
        "duration_min": duration_min,
        "resolved_ts": time.time(),
    }
    try:
        await asyncio.to_thread(_apply_resolve_async, params)
        return True
    except Exception as e:
        log.warning("card_resolve.enqueue_failed", alertname=alertname, error=type(e).__name__)
        return False


# ── воркер (sync) ───────────────────────────────────────────────────────────


def _hhmm(ts: Optional[float]) -> str:
    if not ts:
        return "?"
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%H:%M")


def _send_sync(method: str, url: str, payload: Dict[str, Any]) -> Any:
    """POST/PATCH к Discord с ограниченным ожиданием 429 (как у async-пути)."""
    import httpx  # noqa: PLC0415

    from .service import _parse_retry_after  # noqa: PLC0415

    waited = 0.0
    with httpx.Client(timeout=10.0) as client:
        send = client.post if method == "post" else client.patch
        resp = send(url, json=payload)
        attempts = 1
        while resp.status_code == 429 and attempts < 3 and waited < 10.0:
            wait = min(_parse_retry_after(resp), 10.0 - waited)
            if wait <= 0:
                break
            time.sleep(wait)
            waited += wait
            attempts += 1
            resp = send(url, json=payload)
        return resp


def _count_card(action: str) -> None:
    """Продуктовый счётчик карточек (path=lifecycle). Полноту штормовой
    карточки не считаем: она сводная, сервиса у неё нет по определению."""
    try:
        from app.services.product_metrics import DISCORD_CARDS  # noqa: PLC0415

        DISCORD_CARDS.labels(path="lifecycle", action=action).inc()
    except Exception:  # noqa: BLE001 — метрика не роняет доставку
        pass


def _post_card(url: str, embed: Dict[str, Any]) -> Optional[str]:
    """Новое сообщение (без mention), вернуть msg_id или None."""
    from .routing import _ensure_wait_param  # noqa: PLC0415

    r = _send_sync("post", _ensure_wait_param(url), {
        "embeds": [embed], "allowed_mentions": {"parse": []},
    })
    if r.status_code >= 400:
        log.warning("card.post_failed", status=r.status_code, body=r.text[:300])
        return None
    _count_card("post")
    try:
        return str((r.json() or {}).get("id") or "") or None
    except (ValueError, TypeError):
        return None


def _patch_card(url: str, msg_id: str, embed: Dict[str, Any]) -> int:
    """PATCH сообщения; вернуть HTTP-код (0 — не собрали endpoint)."""
    from .dedup import _webhook_edit_endpoint  # noqa: PLC0415

    endpoint = _webhook_edit_endpoint(url, msg_id)
    if not endpoint:
        return 0
    r = _send_sync("patch", endpoint, {"embeds": [embed]})
    if r.status_code >= 400 and r.status_code != 404:
        log.warning("card.patch_failed", status=r.status_code, body=r.text[:300])
    elif r.status_code < 400:
        _count_card("patch")
    return int(r.status_code)


def merge_storm_meta(
    meta: Optional[Dict[str, Any]], family: str, scope: str, items: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Слить новые срабатывания в состояние шторма. Чистая функция."""
    m: Dict[str, Any] = dict(meta or {})
    m.setdefault("kind", "storm")
    m["family"], m["scope"] = family, scope
    by_name: Dict[str, int] = dict(m.get("by_alertname") or {})
    targets: Dict[str, Dict[str, Any]] = {
        k: dict(v) for k, v in (m.get("targets") or {}).items()
    }
    meta_alerts: Dict[str, int] = dict(m.get("meta_alerts") or {})
    first = m.get("first_ts")
    last = m.get("last_ts")
    for it in items:
        ts = float(it.get("ts") or time.time())
        name = str(it.get("alertname") or "unknown")
        firing = it.get("status") != "resolved"
        if firing:
            first = ts if first is None else min(float(first), ts)
            last = ts if last is None else max(float(last), ts)
        if storm_family(name) is None and is_meta_alert(name):
            if firing:
                meta_alerts[name] = meta_alerts.get(name, 0) + 1
            continue
        if firing:
            by_name[name] = by_name.get(name, 0) + 1
        tgt = str(it.get("target") or name)
        rec = targets.get(tgt) or {"first_ts": ts, "fires": 0}
        if firing:
            rec["fires"] = int(rec.get("fires", 0)) + 1
            rec["state"] = "firing"
            rec["last_ts"] = ts
        else:
            rec["state"] = "resolved"
            rec["resolved_ts"] = ts
        rec["severity"] = it.get("severity") or rec.get("severity")
        targets[tgt] = rec
    if len(targets) > _MAX_TARGETS:
        # Держим самые свежие: старые погасшие цели карточке не нужны.
        keep = sorted(
            targets.items(), key=lambda kv: float(kv[1].get("last_ts") or 0), reverse=True,
        )[:_MAX_TARGETS]
        targets = dict(keep)
        m["targets_truncated"] = True
    m.update(by_alertname=by_name, targets=targets, meta_alerts=meta_alerts,
             first_ts=first, last_ts=last)
    return m


def render_storm_embed(meta: Dict[str, Any], *, ended: bool = False) -> Dict[str, Any]:
    """Embed штормовой карточки по состоянию из meta."""
    family, scope = meta.get("family", "?"), meta.get("scope", "?")
    targets: Dict[str, Dict[str, Any]] = meta.get("targets") or {}
    firing = [t for t, r in targets.items() if r.get("state") == "firing"]
    total_fires = sum(int(v) for v in (meta.get("by_alertname") or {}).values())
    namespaces = sorted({t.split("|")[1] for t in targets if t.count("|") >= 2})
    sev_critical = any((r.get("severity") == "critical") for r in targets.values())
    icon = "🌩️" if not ended else "🌤️"
    title = f"{icon} {scope.upper()} · шторм {family}*: {len(targets)} целей, горят {len(firing)}"
    by_name = sorted((meta.get("by_alertname") or {}).items(), key=lambda kv: -kv[1])
    counters = "\n".join(f"`{n}` ×{c}" for n, c in by_name[:15]) or "—"
    order = sorted(
        targets.items(),
        key=lambda kv: (kv[1].get("state") != "firing", -float(kv[1].get("last_ts") or 0)),
    )
    lines = []
    for t, r in order[:_SHOW_TARGETS]:
        name, ns, obj = (t.split("|", 2) + ["", ""])[:3]
        mark = "🔴" if r.get("state") == "firing" else "✅"
        obj_part = f" · {obj}" if obj and obj != "-" else ""
        lines.append(f"{mark} {ns}{obj_part} — {name} ×{r.get('fires', 0)}")
    if len(order) > _SHOW_TARGETS:
        lines.append(f"… и ещё {len(order) - _SHOW_TARGETS}")
    fields = [
        {"name": "Срабатывания по alertname", "value": counters[:1024], "inline": True},
        {
            "name": "Окно",
            "value": (
                f"первое {_hhmm(meta.get('first_ts'))} UTC\n"
                f"последнее {_hhmm(meta.get('last_ts'))} UTC\n"
                f"всего срабатываний {total_fires}"
            ),
            "inline": True,
        },
        {"name": "Цели", "value": ("\n".join(lines) or "—")[:1024], "inline": False},
    ]
    if namespaces:
        fields.append({
            "name": "Namespace",
            "value": (", ".join(namespaces[:20]) + (f" (+{len(namespaces) - 20})" if len(namespaces) > 20 else ""))[:1024],
            "inline": False,
        })
    if meta.get("meta_alerts"):
        fields.append({
            "name": "Агрегаты",
            "value": ", ".join(f"{n} ×{c}" for n, c in meta["meta_alerts"].items())[:1024],
            "inline": False,
        })
    desc = (
        "Алерты семейства сведены в одну карточку: отдельных карточек на каждый "
        "поток/под больше не будет, эта обновляется."
    )
    if ended:
        desc = "Шторм стих: новых срабатываний нет. " + desc
    color = _COLOR_STORM_QUIET if ended or not firing else (_COLOR_STORM if sev_critical else 0xFAA61A)
    return {
        "title": title[:256],
        "description": desc,
        "color": color,
        "fields": fields,
        "footer": {"text": f"storm · {family}* · {scope} · обновлено {_hhmm(time.time())} UTC"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def _lock_storm_row(db: Any, key: str, family: str, scope: str, now: float) -> Any:
    """Строка штормовой карточки под FOR UPDATE; нет — создать и взять."""
    from sqlalchemy.exc import IntegrityError  # noqa: PLC0415

    from .dedup_store import STORM_SEVERITY, DiscordDedupEntry, _to_dt  # noqa: PLC0415

    row = db.get(DiscordDedupEntry, key, with_for_update=True)
    if row is not None:
        return row
    db.add(DiscordDedupEntry(
        key=key, msg_id="", embed=None, first_ts=_to_dt(now), last_ts=_to_dt(now),
        count=0, alertname=f"storm:{family}"[:255], namespace=scope[:255],
        service=None, severity=STORM_SEVERITY,
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
    return db.get(DiscordDedupEntry, key, with_for_update=True)


def apply_storm_update(
    family: str, scope: str, items: List[Dict[str, Any]], now: Optional[float] = None,
) -> Dict[str, Any]:
    """Слить срабатывания в штормовую карточку и запостить/поправить её.

    Вся операция — под row-lock строки карточки: две задачи одного шторма
    идут по очереди, ни одно срабатывание не теряется, второго сообщения
    не появляется. HTTP внутри транзакции допустим: таблица маленькая,
    блокируется одна строка, а Discord отвечает за доли секунды (429 —
    до 10 с ожидания).
    """
    from .dedup_store import _pg_session, _to_dt, _to_ts  # noqa: PLC0415

    now = now or time.time()
    key = storm_card_key(family, scope)
    url = settings.DISCORD_WEBHOOK_URL
    with _pg_session() as db:
        row = _lock_storm_row(db, key, family, scope, now)
        if row is None:
            return {"outcome": "no_row"}
        meta = row.meta if isinstance(row.meta, dict) else None
        # Строка от прошлого, уже стихшего шторма (janitor ещё не убрал) —
        # начинаем новый шторм и новую карточку.
        if meta and row.last_ts is not None and _to_ts(row.last_ts) < now - _quiet_sec():
            if row.msg_id and url and not settings.DISCORD_DRY_RUN:
                # Финализатор ещё не успел: гасим старую карточку сами,
                # best-effort — исход на новый шторм не влияет.
                _patch_card(url, row.msg_id, render_storm_embed(meta, ended=True))
            meta, row.msg_id, row.count = None, "", 0
            row.first_ts = _to_dt(now)
        meta = merge_storm_meta(meta, family, scope, items)
        embed = render_storm_embed(meta)
        outcome = "dry_run"
        if settings.DISCORD_DRY_RUN or not url:
            log.info("storm.card_dry_run", family=family, scope=scope,
                     targets=len(meta.get("targets") or {}), webhook=bool(url))
        else:
            outcome = "patched"
            status = _patch_card(url, row.msg_id, embed) if row.msg_id else 404
            if status == 404 or status == 0:
                new_id = _post_card(url, embed)
                if new_id:
                    row.msg_id = new_id
                    outcome = "posted"
                else:
                    outcome = "post_failed"
            elif status >= 400:
                outcome = "patch_failed"
        if outcome in ("post_failed", "patch_failed"):
            # Сообщения нет или правка не легла (5xx, 429 после ожидания,
            # 403) — не фиксируем meta/счётчики: Celery повторит задачу
            # (autoretry), и срабатывания не потеряются из карточки.
            db.rollback()
            raise RuntimeError(f"storm card {outcome.replace('_', ' ')}")
        row.meta = meta
        row.embed = embed
        row.count = int(row.count or 0) + sum(1 for i in items if i.get("status") != "resolved")
        row.last_ts = _to_dt(now)
        db.commit()
    log.info("storm.card_updated", family=family, scope=scope, outcome=outcome,
             items=len(items), targets=len(meta.get("targets") or {}))
    return {"outcome": outcome, "targets": len(meta.get("targets") or {})}


def finalize_quiet_storms(now: Optional[float] = None) -> Dict[str, int]:
    """Стихшие штормы: финальный PATCH карточки (ended) и удаление строки.

    Без этого карточка навсегда оставалась «шторм идёт, горят N», а purge
    молча удалял строку. Зовётся beat-задачей `discord_dedup_purge` ДО
    purge. Правка не легла (не 404) — строка остаётся до следующего тика;
    purge удалит её не раньше STORM_FINALIZE_GRACE_SECONDS после quiet.
    """
    from .dedup_store import (STORM_SEVERITY, DiscordDedupEntry,  # noqa: PLC0415
                              _pg_session, _to_dt)

    now = now or time.time()
    url = settings.DISCORD_WEBHOOK_URL or ""
    live = bool(url) and not settings.DISCORD_DRY_RUN
    res = {"finalized": 0, "failed": 0}
    with _pg_session() as db:
        rows = (
            db.query(DiscordDedupEntry)
            .filter(DiscordDedupEntry.severity == STORM_SEVERITY,
                    DiscordDedupEntry.last_ts < _to_dt(now - _quiet_sec()))
            .with_for_update(skip_locked=True)
            .all()
        )
        for row in rows:
            meta = row.meta if isinstance(row.meta, dict) else None
            if live and row.msg_id and meta:
                status = _patch_card(url, row.msg_id, render_storm_embed(meta, ended=True))
                if status >= 400 and status != 404:
                    res["failed"] += 1
                    continue
            db.delete(row)
            res["finalized"] += 1
        db.commit()
    if rows:
        log.info("storm.finalized", **res)
    return res


def _resolved_embed(embed: Dict[str, Any], resolved_ts: float, duration_min: Optional[int]) -> Dict[str, Any]:
    """Исходная карточка → «погасла»: зелёный цвет, ✅ в заголовке, конец в футере."""
    out = dict(embed or {})
    title = str(out.get("title") or "")
    if not title.startswith("✅"):
        # Иконку severity (первый «слово»-эмодзи) заменяем на ✅.
        head, _, rest = title.partition(" ")
        title = f"✅ {rest}" if rest and not head.isalnum() else f"✅ {title}"
    out["title"] = title[:256]
    out["color"] = _COLOR_RESOLVED
    dur = ""
    if duration_min is not None and duration_min >= 0:
        h, mnt = divmod(int(duration_min), 60)
        dur = f", длился {h}ч {mnt}м" if h else f", длился {mnt}м"
    footer = str((out.get("footer") or {}).get("text") or "").split(" · ✅ resolved", 1)[0]
    out["footer"] = {"text": f"{footer} · ✅ resolved {_hhmm(resolved_ts)} UTC{dur}".strip(" ·")[:2048]}
    return out


def apply_resolve_edit(
    *,
    alertname: str,
    namespace: Optional[str],
    service: Optional[str],
    severity: str,
    duration_min: Optional[int],
    resolved_ts: Optional[float] = None,
) -> str:
    """Правка исходной карточки по resolve; fallback — прежний notice.

    Возвращает исход: edited | notice | skipped | dry_run.
    """
    from .dedup import _compute_enriched_key  # noqa: PLC0415
    from .dedup_store import DiscordDedupEntry, _max_age_sec, _pg_session, _to_ts  # noqa: PLC0415

    now = time.time()
    resolved_ts = resolved_ts or now
    url = settings.DISCORD_WEBHOOK_URL
    key = _compute_enriched_key(alertname, namespace, service, severity)
    if key and url:
        try:
            with _pg_session() as db:
                row = db.get(DiscordDedupEntry, key, with_for_update=True)
                # Окно дедупа тут не важно: карточка может быть старше его
                # (алерт горел час, AM повторов не слал). Важно, что она есть
                # и не старше потолка жизни карточки.
                if row is not None and row.msg_id and _to_ts(row.first_ts) >= now - _max_age_sec():
                    embed = _resolved_embed(row.embed or {}, resolved_ts, duration_min)
                    if settings.DISCORD_DRY_RUN:
                        log.info("card_resolve.dry_run", alertname=alertname, key=key[:12])
                        return "dry_run"
                    status = _patch_card(url, row.msg_id, embed)
                    if 200 <= status < 300:
                        meta = dict(row.meta) if isinstance(row.meta, dict) else {}
                        meta["resolved_ts"] = resolved_ts
                        row.meta = meta
                        row.embed = embed
                        db.commit()
                        log.info("card_resolve.edited", alertname=alertname, key=key[:12])
                        return "edited"
                    log.info("card_resolve.patch_miss", alertname=alertname, status=status)
        except Exception as e:
            log.warning("card_resolve.lookup_failed", alertname=alertname, error=type(e).__name__)
    # Fallback — поведение до флага: notice только по critical и не короче
    # DISCORD_RESOLVED_NOTICE_MIN_MINUTES.
    from .service import resolved_notice_wanted  # noqa: PLC0415

    if severity != "critical" or not resolved_notice_wanted(duration_min) or not url:
        return "skipped"
    target = "/".join(p for p in (namespace, service) if p)
    embed = _resolved_embed(
        {"title": f"✅ resolved: {alertname}", "description": target, "footer": {"text": ""}},
        resolved_ts, duration_min,
    )
    embed["title"] = f"✅ resolved: {alertname}"[:256]
    embed["timestamp"] = datetime.now(timezone.utc).isoformat()
    if settings.DISCORD_DRY_RUN:
        log.info("card_resolve.dry_run_notice", alertname=alertname)
        return "dry_run"
    return "notice" if _post_card(url, embed) else "skipped"
