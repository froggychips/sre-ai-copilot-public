"""Наблюдаемые сетевые связи (conntrack) в графе — TICKET-19745.

Источник — снимок сборщика `scripts/netflow_collect.py` (CronJob
netflow-collector, свой SA): conntrack со всех нод, сопоставленный с
Running-подами В МОМЕНТ СБОРА, агрегированный до workload → workload
(+ Service, протокол, порт). Снимок лежит в ConfigMap; здесь его принимают
в `kg_observed_flows` и отвечают на вопросы радиуса поражения.

Почему не exec из копилота и не метрики Calico:
  * Calico в кластере 3.27 — flow-логов (Goldmane/Whisker, 3.30+) нет, а
    метрики felix — счётчики политик без пар src/dst;
  * exec на 58 нод из воркера — лишнее право у процесса, который читает
    тексты алертов и логи. Сборщик живёт отдельно, его exec ограничен
    ValidatingAdmissionPolicy ровно командой `conntrack -L` в calico-node;
  * сопоставлять адреса по графу копилота поздно: граф обновляется раз в
    15–60 мин, а IP завершённых подов переиспользуются за минуты (ложные
    межсквадовые связи первого среза TICKET-19727). Сборщик делает снимок подов
    сразу после conntrack.

Ограничения (они же — Known Unknowns в ответе радиуса):
  * conntrack — момент времени: редкие связи (бэкапы, кнопки TeamCity, cron)
    попадают в снимок, только если были открыты в момент сбора (TCP
    TIME_WAIT держится ~2 мин, ESTABLISHED — пока живо соединение);
  * hostNetwork-поды и ноды не сопоставляются (их IP — IP ноды).
"""
from __future__ import annotations

import base64
import gzip
import json
import logging
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.config import settings
from app.core.timeutil import parse_ts
from app.knowledge_graph.schema import ObservedFlow, ObservedFlowSnapshot

log = logging.getLogger(__name__)

#: Источник для эпистемики: «наблюдалось», как endpoints с готовыми подами.
OBSERVED_FLOW_SOURCE = "kg_observed_flows/conntrack"

SUPPORTED_SNAPSHOT_VERSION = 1


class SnapshotError(ValueError):
    """Снимок не прочитан: нет ConfigMap, битый gzip/JSON, чужая версия."""


@dataclass(frozen=True)
class FlowRow:
    src_namespace: str
    src_workload: str
    src_kind: str
    dst_namespace: str
    dst_workload: str
    dst_kind: str
    dst_service: str
    protocol: str
    port: int
    conns: int
    src_labels: Dict[str, str]
    dst_labels: Dict[str, str]

    @property
    def key(self) -> Tuple[str, str, str, str, str, str, int]:
        return (self.src_namespace, self.src_workload, self.dst_namespace, self.dst_workload,
                self.dst_service, self.protocol, self.port)


def _csv(value: str) -> Set[str]:
    return {v.strip() for v in (value or "").split(",") if v.strip()}


def snapshot_time(value: Any) -> datetime:
    """ISO-время сборщика → naive UTC (так в БД, SEMANTIC_CONTRACT §10)."""
    dt = parse_ts(value)
    if dt is None:
        raise SnapshotError(f"нет или битое collected_at: {value!r}")
    return dt


def decode_snapshot(blob_b64: str) -> Dict[str, Any]:
    try:
        payload = json.loads(gzip.decompress(base64.b64decode(blob_b64)))
    except Exception as e:  # noqa: BLE001
        raise SnapshotError(f"снимок не читается: {type(e).__name__}") from e
    if not isinstance(payload, dict) or payload.get("version") != SUPPORTED_SNAPSHOT_VERSION:
        raise SnapshotError(f"неизвестная версия снимка: {payload.get('version') if isinstance(payload, dict) else None}")
    return payload


def expand_snapshot(payload: Dict[str, Any]) -> List[FlowRow]:
    """Компактный снимок (индексы на таблицы workload/service) → строки."""
    wls = payload.get("workloads") or []
    svcs = payload.get("services") or []
    out: List[FlowRow] = []
    for row in payload.get("flows") or []:
        try:
            si, di, svi, proto, port, conns = row
            s, d = wls[si], wls[di]
            svc = svcs[svi][1] if isinstance(svi, int) and svi >= 0 else ""
        except (ValueError, IndexError, TypeError):
            continue
        out.append(FlowRow(
            src_namespace=s[0], src_kind=s[1], src_workload=s[2],
            dst_namespace=d[0], dst_kind=d[1], dst_workload=d[2],
            dst_service=svc, protocol=str(proto), port=int(port), conns=int(conns),
            src_labels=dict(s[3] or {}), dst_labels=dict(d[3] or {}),
        ))
    return out


def noise_reason(row: FlowRow) -> Optional[str]:
    """Почему связь — шум для графа (или None). Флаги — OBSERVED_FLOWS_DROP_*."""
    if settings.OBSERVED_FLOWS_DROP_DNS and row.port == 53:
        return "dns"
    if settings.OBSERVED_FLOWS_DROP_SCRAPE and row.src_namespace in _csv(settings.OBSERVED_FLOWS_SCRAPE_NAMESPACES):
        return "scrape"
    return None


def read_snapshot_configmap() -> Optional[str]:
    """binaryData `flows.json.gz` ConfigMap-а снимка или None, если его нет.

    `kubectl get configmap` в своём namespace — право есть у SA sre-ai
    (Role sre-ai-read). Синхронный subprocess: вызывается только из
    Celery-задачи.
    """
    from app.knowledge_graph.kubectl_breaker import run_kubectl

    out = run_kubectl(
        ["kubectl", "-n", settings.OBSERVED_FLOWS_CONFIGMAP_NAMESPACE, "get", "configmap",
         settings.OBSERVED_FLOWS_CONFIGMAP, "-o", "json"],
        timeout=30, operation="get configmap netflow",
    )
    if out.returncode != 0:
        if "NotFound" in (out.stderr or ""):
            return None
        raise SnapshotError(f"kubectl get configmap: {(out.stderr or '').strip()[:200]}")
    data = json.loads(out.stdout or "{}")
    return ((data.get("binaryData") or {}).get("flows.json.gz")) or None


def ingest_snapshot(db: Session, payload: Dict[str, Any], *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Принять снимок: upsert связей, запись о снимке, retention. Идемпотентно
    по `collected_at`."""
    now = now or datetime.utcnow()
    collected_at = snapshot_time(payload.get("collected_at"))
    max_age = timedelta(hours=settings.OBSERVED_FLOWS_MAX_SNAPSHOT_AGE_HOURS)
    if now - collected_at > max_age:
        return {"status": "stale_snapshot", "collected_at": collected_at.isoformat()}
    if db.query(ObservedFlowSnapshot.id).filter(ObservedFlowSnapshot.collected_at == collected_at).first():
        return {"status": "already_ingested", "collected_at": collected_at.isoformat()}

    rows = expand_snapshot(payload)
    dropped: Dict[str, int] = dict(payload.get("dropped") or {})
    kept: Dict[Tuple[str, str, str, str, str, str, int], FlowRow] = {}
    for r in rows:
        reason = noise_reason(r)
        if reason:
            dropped[reason] = dropped.get(reason, 0) + 1
            continue
        prev = kept.get(r.key)
        kept[r.key] = r if prev is None else FlowRow(**{**prev.__dict__, "conns": prev.conns + r.conns})

    existing: Dict[Tuple[str, str, str, str, str, str, int], ObservedFlow] = {}
    if kept:
        dst_ns = {k[2] for k in kept}
        for f in db.query(ObservedFlow).filter(ObservedFlow.dst_namespace.in_(dst_ns)).all():
            existing[(f.src_namespace, f.src_workload, f.dst_namespace, f.dst_workload,
                      f.dst_service, f.protocol, f.port)] = f
    inserted = updated = 0
    for key, r in kept.items():
        cur = existing.get(key)
        if cur is None:
            db.add(ObservedFlow(
                src_namespace=r.src_namespace, src_workload=r.src_workload, src_kind=r.src_kind,
                dst_namespace=r.dst_namespace, dst_workload=r.dst_workload, dst_kind=r.dst_kind,
                dst_service=r.dst_service, protocol=r.protocol, port=r.port,
                first_seen_at=collected_at, last_seen_at=collected_at, seen_count=1,
                conns_last=r.conns, src_labels=r.src_labels, dst_labels=r.dst_labels,
            ))
            inserted += 1
        else:
            if collected_at > cur.last_seen_at:
                cur.last_seen_at = collected_at
                cur.conns_last = r.conns
                cur.src_labels = r.src_labels
                cur.dst_labels = r.dst_labels
            cur.seen_count = (cur.seen_count or 0) + 1
            updated += 1
    db.add(ObservedFlowSnapshot(
        collected_at=collected_at, ingested_at=now,
        nodes_total=int(payload.get("nodes_total") or 0),
        nodes_failed=len(payload.get("nodes_failed") or []),
        flows_total=len(rows), flows_kept=len(kept), dropped=dropped,
    ))
    cutoff = now - timedelta(days=settings.OBSERVED_FLOWS_RETENTION_DAYS)
    purged = db.query(ObservedFlow).filter(ObservedFlow.last_seen_at < cutoff).delete(synchronize_session=False)
    db.query(ObservedFlowSnapshot).filter(ObservedFlowSnapshot.collected_at < cutoff).delete(synchronize_session=False)
    db.commit()
    return {"status": "ingested", "collected_at": collected_at.isoformat(), "flows_total": len(rows),
            "kept": len(kept), "inserted": inserted, "updated": updated, "purged": purged,
            "nodes_failed": len(payload.get("nodes_failed") or []), "dropped": dropped}


def sync_observed_flows(db: Session) -> Dict[str, Any]:
    """Тело beat-task `kg_observed_flows_sync`."""
    if not settings.OBSERVED_FLOWS_SYNC_ENABLED:
        return {"status": "skipped", "reason": "OBSERVED_FLOWS_SYNC_ENABLED=false"}
    try:
        blob = read_snapshot_configmap()
    except (SnapshotError, subprocess.TimeoutExpired, OSError) as e:
        return {"status": "error", "error": str(e)[:300]}
    if blob is None:
        return {"status": "no_snapshot"}
    try:
        return ingest_snapshot(db, decode_snapshot(blob))
    except SnapshotError as e:
        return {"status": "error", "error": str(e)}


# ── чтение: радиус поражения и предполётный чек ──────────────────────────


@dataclass(frozen=True)
class Coverage:
    snapshots: int
    first_at: Optional[datetime]
    last_at: Optional[datetime]
    #: Покрыто ли окно `stale_days` снимками: первый снимок старше окна и
    #: последний — свежий. Только тогда «трафика нет N дней» что-то значит.
    covers_window: bool
    fresh: bool

    def as_dict(self) -> Dict[str, Any]:
        return {"snapshots": self.snapshots, "first_at": self.first_at, "last_at": self.last_at,
                "covers_window": self.covers_window, "fresh": self.fresh}


def coverage(db: Session, *, stale_days: int, now: Optional[datetime] = None) -> Coverage:
    now = now or datetime.utcnow()
    cnt, first, last = db.query(
        func.count(ObservedFlowSnapshot.id),
        func.min(ObservedFlowSnapshot.collected_at),
        func.max(ObservedFlowSnapshot.collected_at),
    ).one()
    fresh = last is not None and now - last <= timedelta(hours=settings.OBSERVED_FLOWS_MAX_SNAPSHOT_AGE_HOURS)
    covers = bool(fresh and first is not None and now - first >= timedelta(days=stale_days))
    return Coverage(int(cnt or 0), first, last, covers, fresh)


def flows_into(db: Session, namespace: str, name: str, *, since: Optional[datetime] = None) -> List[ObservedFlow]:
    """Связи, входящие в узел (namespace, name): по workload-у назначения или
    по Service, через который на него ходили."""
    q = db.query(ObservedFlow).filter(
        ObservedFlow.dst_namespace == namespace,
        or_(ObservedFlow.dst_workload == name, ObservedFlow.dst_service == name),
    )
    if since is not None:
        q = q.filter(ObservedFlow.last_seen_at >= since)
    return q.all()


def group_callers(flows: Iterable[ObservedFlow]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Связи → {(src_ns, src_workload): сводка}: порты, сколько снимков
    (максимум по портам), последний раз, соединений в последнем снимке."""
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for f in flows:
        key = (f.src_namespace, f.src_workload)
        e = out.setdefault(key, {"namespace": f.src_namespace, "workload": f.src_workload,
                                 "ports": set(), "seen_count": 0, "last_seen_at": None,
                                 "conns_last": 0})
        e["ports"].add(f"{f.port}/{f.protocol}")
        e["seen_count"] = max(e["seen_count"], int(f.seen_count or 0))
        if e["last_seen_at"] is None or f.last_seen_at > e["last_seen_at"]:
            e["last_seen_at"] = f.last_seen_at
        e["conns_last"] += int(f.conns_last or 0)
    for e in out.values():
        e["ports"] = sorted(e["ports"])
    return out


def observed_note(seen_count: int, last_seen_at: Optional[datetime]) -> str:
    when = last_seen_at.strftime("%d.%m %H:%M UTC") if last_seen_at else "—"
    return f"наблюдалось {seen_count} раз, последний раз {when}"
