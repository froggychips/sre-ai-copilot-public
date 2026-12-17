"""Долгоиграющие хроники: алерт неделями горит/флапает, а в канале никто не реагирует.

Зачем. Замер 17.12.2026 в канале алертов: ~240 карточек vmagent, ~130
ScrapePoolHasNoTargets, ~110 SeqStorageNearLimit висят неделями без реакции;
реакции люди ставят только на прод-события. L2 (alert_dedup) глушит повторы
лишь внутри 6-часового окна, а после него хроник снова получает карточку —
и так каждый день.

Решение в два шага, оба под флагами (config: CHRONIC_LONGTERM_*):

  * beat раз в час (`refresh_chronic_set`) считает по kg_incidents, какие
    (alertname, namespace, сервис) были активны в ≥ MIN_ACTIVE_DAYS разных
    сутках последних DAYS суток, и кладёт ключи `alertname|сервис` в Redis-set.
    API на пути карточки только спрашивает членство (`is_chronic_longterm`,
    async Redis, без SQL) — тяжёлое остаётся в Celery.
  * раз в неделю (`send_weekly_chronic_report`) тот же список уходит в #stats
    с владельцем (kg_services.team_owner, иначе владелец namespace).

Чего здесь НЕТ: реакций Discord копилот не читает, поэтому «без реакции»
приближено так: critical не глушится никогда, а шумовые инциденты
(kg_incidents.noise) в расчёт не входят — их карточек и так нет.

Ключ совпадает с ключом L2-дедупа (alertname, сервис без namespace), то есть
хроника в одном namespace глушит карточку того же сервиса в другом, если оба
namespace разрешены CHRONIC_LONGTERM_NAMESPACES.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Set, Tuple

import structlog
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings

log = structlog.get_logger()

#: Redis-set ключей `alertname|сервис`, которые сейчас считаются хроникой.
REDIS_SET_KEY = "alert:chronic_longterm:v1"
#: Набор живёт чуть дольше трёх тиков beat-а: умер beat — глушение само
#: снимается, а не держится вечно по устаревшему списку.
REDIS_SET_TTL_SECONDS = 3 * 3600 + 600

_SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1}


def member(alertname: str, service: str) -> str:
    return f"{alertname}|{service}"


def _ns_allowed(namespace: Optional[str]) -> bool:
    if not namespace:
        return False
    patterns = settings.CHRONIC_LONGTERM_NAMESPACES or []
    return any(p and fnmatchcase(namespace, p) for p in patterns)


@dataclass
class ChronicEntry:
    alertname: str
    namespace: str
    service: str
    service_id: Optional[int] = None
    days: Set[date] = field(default_factory=set)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    incidents: int = 0
    reopens: int = 0
    severity: Optional[str] = None
    owner: Optional[str] = None

    @property
    def active_days(self) -> int:
        return len(self.days)


def _days_covered(start: datetime, end: datetime) -> Set[date]:
    out: Set[date] = set()
    d = start.date()
    while d <= end.date():
        out.add(d)
        d += timedelta(days=1)
    return out


def compute_chronic(db: Session, now: Optional[datetime] = None) -> List[ChronicEntry]:
    """Хроники по kg_incidents за CHRONIC_LONGTERM_DAYS суток. Синхронный SQL.

    Активность инцидента — сутки от opened_at до resolved_at (открытый — до
    now), обрезанные окном. Берутся только инциденты из одного alertname
    (иначе сутки не атрибутировать), плюс непрерывно горящие строки kg_alerts.
    critical и шум (kg_incidents.noise, raw.noise_rule) в набор не попадают.
    """
    from app.knowledge_graph.schema import KGIncident

    now = (now or datetime.now(timezone.utc)).replace(tzinfo=None)
    days = max(1, int(settings.CHRONIC_LONGTERM_DAYS))
    min_active = max(1, int(settings.CHRONIC_LONGTERM_MIN_ACTIVE_DAYS))
    since = now - timedelta(days=days)
    rows = (
        db.query(
            KGIncident.namespace, KGIncident.service_name, KGIncident.service_id,
            KGIncident.alertnames, KGIncident.opened_at, KGIncident.resolved_at,
            KGIncident.last_alert_at, KGIncident.severity, KGIncident.reopened_count,
        )
        .filter(KGIncident.noise.is_(False))
        .filter(KGIncident.opened_at <= now)
        .filter(or_(KGIncident.resolved_at.is_(None), KGIncident.resolved_at >= since))
        .all()
    )
    acc: Dict[Tuple[str, str, str], ChronicEntry] = {}
    critical: Set[Tuple[str, str, str]] = set()
    for r in rows:
        ns = str(r.namespace or "")
        if not _ns_allowed(ns):
            continue
        start = max(r.opened_at, since)
        end = min(r.resolved_at or now, now)
        if end < start:
            continue
        names = list(r.alertnames or [])
        if len(names) != 1:
            # Инцидент из нескольких алертов: сутки нельзя честно отдать
            # каждому — сигнальный алерт, присоединившийся к недельному
            # инциденту, иначе стал бы «хроникой» и потерял карточку.
            continue
        covered = _days_covered(start, end)
        sev = (r.severity or "").lower()
        for an in names:
            key = (str(an), ns, str(r.service_name))
            if sev == "critical":
                critical.add(key)
            e = acc.get(key)
            if e is None:
                e = acc[key] = ChronicEntry(
                    alertname=key[0], namespace=ns, service=key[2], service_id=r.service_id,
                )
            e.days |= covered
            e.incidents += 1
            e.reopens += int(r.reopened_count or 0)
            e.first_seen = min(filter(None, [e.first_seen, r.opened_at]))
            e.last_seen = max(filter(None, [e.last_seen, r.last_alert_at, r.resolved_at]))
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get((e.severity or "").lower(), 0):
                e.severity = r.severity
    _add_continuous(db, acc, critical, now, since)
    out = [
        e for k, e in acc.items()
        if k not in critical and e.active_days >= min_active
    ]
    out.sort(key=lambda e: (-e.active_days, -e.incidents, e.namespace, e.service))
    return out


#: Открытая строка kg_alerts, о которой AM молчит дольше этого, — фантом
#: (как CONTINUOUS_SEEN_WITHIN_HOURS в chronic_digest).
_SEEN_WITHIN_HOURS = 12


def _add_continuous(
    db: Session,
    acc: Dict[Tuple[str, str, str], ChronicEntry],
    critical: Set[Tuple[str, str, str]],
    now: datetime,
    since: datetime,
) -> None:
    """Алерт, горящий непрерывно всё окно (строка kg_alerts открыта с до `since`).

    Нужен в дополнение к kg_incidents: эпизод одного алерта в инциденте с
    другими алертами там отброшен, а непрерывный алерт точен по fingerprint.
    """
    from app.knowledge_graph.schema import AlertEvent, Service
    from app.services.alert_noise_rule import is_rule_noise_raw

    rows = (
        db.query(
            AlertEvent.alertname, AlertEvent.severity, AlertEvent.fired_at, AlertEvent.raw,
            AlertEvent.service_id, Service.namespace.label("ns"), Service.name.label("svc"),
        )
        .join(Service, Service.id == AlertEvent.service_id)
        .filter(AlertEvent.resolved_at.is_(None))
        .filter(AlertEvent.fired_at <= since)
        .filter(AlertEvent.last_notified_at >= now - timedelta(hours=_SEEN_WITHIN_HOURS))
        .all()
    )
    for r in rows:
        ns = str(r.ns or "")
        if not _ns_allowed(ns) or is_rule_noise_raw(r.raw):
            continue
        key = (str(r.alertname), ns, str(r.svc))
        if (r.severity or "").lower() == "critical":
            critical.add(key)
        e = acc.get(key)
        if e is None:
            e = acc[key] = ChronicEntry(
                alertname=key[0], namespace=ns, service=key[2], service_id=r.service_id,
                severity=r.severity,
            )
        e.days |= _days_covered(since, now)
        e.first_seen = min(filter(None, [e.first_seen, r.fired_at]))
        e.last_seen = now


def attach_owners(db: Session, entries: List[ChronicEntry]) -> None:
    """Владелец: kg_services.team_owner, иначе владелец namespace из KG."""
    from app.knowledge_graph.schema import Namespace, Service

    ids = {e.service_id for e in entries if e.service_id}
    teams: Dict[int, str] = {}
    if ids:
        for sid, team in db.query(Service.id, Service.team_owner).filter(Service.id.in_(ids)).all():
            if team:
                teams[int(sid)] = str(team)
    nss = {e.namespace for e in entries}
    ns_owner: Dict[str, str] = {}
    if nss:
        for name, login in db.query(Namespace.namespace, Namespace.owner_login).filter(
            Namespace.namespace.in_(nss),
        ).all():
            if login:
                ns_owner[str(name)] = str(login)
    for e in entries:
        e.owner = (teams.get(e.service_id) if e.service_id else None) or ns_owner.get(e.namespace)


def refresh_chronic_set(db: Session, client: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Пересчитать Redis-set хроник. Sync (Celery). `client` — sync redis."""
    if not settings.CHRONIC_LONGTERM_ENABLED:
        client.delete(REDIS_SET_KEY)
        return {"status": "skipped", "reason": "CHRONIC_LONGTERM_ENABLED=false"}
    entries = compute_chronic(db, now=now)
    members = sorted({member(e.alertname, e.service) for e in entries})
    tmp = REDIS_SET_KEY + ":tmp"
    pipe = client.pipeline()
    pipe.delete(tmp)
    if members:
        pipe.sadd(tmp, *members)
        pipe.expire(tmp, REDIS_SET_TTL_SECONDS)
        pipe.rename(tmp, REDIS_SET_KEY)
    else:
        pipe.delete(REDIS_SET_KEY)
    pipe.execute()
    log.info("chronic_longterm.refreshed", keys=len(members))
    return {"status": "ok", "keys": len(members)}


def namespace_in_scope(namespace: Optional[str]) -> bool:
    """Namespace входит в CHRONIC_LONGTERM_NAMESPACES (набор считается только
    по ним). Ключ набора — без namespace, поэтому глушение на входе обязано
    проверять и namespace алерта: иначе хроника из разрешённого ns глушила
    бы тот же alertname|сервис в ns вне раскатки."""
    return _ns_allowed(namespace)


async def is_chronic_longterm(client: Any, alertname: str, service: str) -> bool:
    """Членство в наборе (async redis). Fail-open: ошибка → False."""
    try:
        return bool(await client.sismember(REDIS_SET_KEY, member(alertname, service)))
    except Exception as e:
        log.warning("chronic_longterm.check_failed", error=type(e).__name__)
        return False


# ── Еженедельный отчёт ────────────────────────────────────────────────────

REPORT_SHOW_ROWS = 25


def format_report(entries: List[ChronicEntry], days: int, muted: bool) -> str:
    if not entries:
        return ""
    head = (
        f"**🗂 Хронические алерты за {days} сут** (активны ≥"
        f"{settings.CHRONIC_LONGTERM_MIN_ACTIVE_DAYS} сут из {days}, без critical)"
    )
    sub = (
        "Карточки по ним в канал алертов не идут — список здесь, раз в неделю. "
        "Починить или поправить правило — дело владельца."
        if muted else
        "Глушение карточек выключено (CHRONIC_LONGTERM_ENABLED=false) — это "
        "список кандидатов."
    )
    lines = [head, sub, ""]
    for e in entries[:REPORT_SHOW_ROWS]:
        owner = f"владелец `{e.owner}`" if e.owner else "владелец не определён"
        sev = f" · {e.severity}" if e.severity else ""
        lines.append(
            f"• `{e.alertname}` · `{e.namespace}/{e.service}`{sev} · "
            f"{e.active_days} сут · инцидентов {e.incidents}, повторов {e.reopens} · {owner}"
        )
    if len(entries) > REPORT_SHOW_ROWS:
        lines.append(f"_(+{len(entries) - REPORT_SHOW_ROWS} ещё)_")
    return "\n".join(lines)


async def send_weekly_chronic_report(db: Session) -> Dict[str, Any]:
    if not settings.CHRONIC_LONGTERM_REPORT_ENABLED:
        return {"status": "skipped", "reason": "CHRONIC_LONGTERM_REPORT_ENABLED=false"}
    entries = compute_chronic(db)
    attach_owners(db, entries)
    content = format_report(
        entries, int(settings.CHRONIC_LONGTERM_DAYS), bool(settings.CHRONIC_LONGTERM_ENABLED),
    )
    if not content:
        log.info("chronic_longterm.report_empty")
        return {"status": "empty", "rows": 0}
    from app.services.discord_service import DiscordService
    await DiscordService().send_stats_report(content)
    return {"status": "sent", "rows": len(entries)}
