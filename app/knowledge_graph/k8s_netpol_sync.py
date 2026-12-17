"""Сетевые политики → kg_netpol_state + события kg_netpol_changes.

Источник для гипотезы «соединения режет сетевая политика» (TICKET-19727): когда
GlobalNetworkPolicy в режиме Log заменят на Deny, таймауты и connection
refused без подсказки выглядят как падение сервиса. Граф должен знать, что
и когда в политиках менялось.

Как устроено. Раз в 10 минут (beat `kg_netpol_sync`, очередь sync) —
лёгкий `kubectl get -o json` по трём видам: Calico GlobalNetworkPolicy и
NetworkPolicy (`crd.projectcalico.org/v1`), k8s NetworkPolicy. Без watch и
без похода в API из async-хендлеров: всё в Celery. Объект нормализуется
(`netpol.normalize_policy`), его spec_hash сравнивается с последним
известным состоянием:

  * нового ключа не было → `created` (или `baseline`, если источник
    опрашивается впервые: объекты были и до нас);
  * spec_hash другой → `updated`;
  * ключ пропал из успешного ответа → `deleted`;
  * пересоздан с тем же spec (helm переустановил сквад) → не событие.

Время события — по managedFields объекта (точнее тика), но не раньше
прошлого прогона и не позже текущего; у удаления — время тика.

Сбой kubectl (таймаут, Forbidden, брейкер) пропускает вид целиком: никаких
удалений из неполного ответа. Пустой ответ при непустом состоянии — тоже
не «все политики удалены», а повод не трогать состояние.

CLI (только чтение кластера, пишет в граф):
    python -m app.knowledge_graph.k8s_netpol_sync
"""
from __future__ import annotations

import json
import logging
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.knowledge_graph.kubectl_breaker import KubectlCircuitOpen, run_kubectl
from app.knowledge_graph.netpol import (CHANGE_CREATED, CHANGE_DELETED,
                                        CHANGE_UPDATED, KIND_CALICO_NP,
                                        KIND_GNP, KIND_K8S_NP, effect_of,
                                        normalize_policy)
from app.knowledge_graph.schema import NetpolChange, NetpolState

log = logging.getLogger(__name__)

#: Вид → (ресурс kubectl, namespaced). Ресурсы с группой явно: короткое имя
#: networkpolicies у kubectl неоднозначно (k8s и Calico).
RESOURCES: Dict[str, Tuple[str, str, bool]] = {
    "gnp": (KIND_GNP, "globalnetworkpolicies.crd.projectcalico.org", False),
    "calico_np": (KIND_CALICO_NP, "networkpolicies.crd.projectcalico.org", True),
    "k8s_np": (KIND_K8S_NP, "networkpolicies.networking.k8s.io", True),
}

# Замер 17.12.2026: k8s NetworkPolicy -A — 1314 объектов, ~3,5 МБ, ~3 с.
_KUBECTL_TIMEOUT_S = 60
_KUBECTL_CHUNK = 500


class NetpolFetchError(RuntimeError):
    """kubectl не дал полный список — вид пропускается без удалений."""


def _kubectl_list(resource: str, namespaced: bool) -> List[Dict[str, Any]]:
    args = ["kubectl", "get", resource, "-o", "json", "--show-managed-fields",
            f"--chunk-size={_KUBECTL_CHUNK}"]
    if namespaced:
        args.append("-A")
    try:
        proc = run_kubectl(args, timeout=_KUBECTL_TIMEOUT_S, operation="netpol_sync")
    except KubectlCircuitOpen as e:
        raise NetpolFetchError(f"breaker open: {e}") from e
    except subprocess.TimeoutExpired as e:
        raise NetpolFetchError("timeout") from e
    if proc.returncode != 0:
        raise NetpolFetchError((proc.stderr or "").strip()[:200] or f"rc={proc.returncode}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as e:
        raise NetpolFetchError(f"bad json: {e}") from e
    items = data.get("items")
    if not isinstance(items, list):
        raise NetpolFetchError("ответ без items")
    return items


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _event_ts(policy: Dict[str, Any], *, lo: Optional[datetime], now: datetime) -> datetime:
    """Время правки по managedFields, обрезанное окном (прошлый тик, сейчас]."""
    ts = _parse_iso(policy.get("changed_at")) or now
    if ts > now:
        ts = now
    if lo is not None and ts < lo:
        ts = lo
    return ts


def enabled_kinds(raw: str) -> List[str]:
    return [k for k in (p.strip() for p in (raw or "").split(",")) if k in RESOURCES]


def sync_kind(db: Session, key: str, items: List[Dict[str, Any]], *,
              now: datetime) -> Dict[str, int]:
    """Дифф одного вида с kg_netpol_state; пишет события. Без commit."""
    kind = RESOURCES[key][0]
    stats = {"fetched": 0, "created": 0, "updated": 0, "deleted": 0, "baseline": 0,
             "unchanged": 0, "recreated_same_spec": 0}
    rows = {(r.namespace or "", r.name): r
            for r in db.query(NetpolState).filter(NetpolState.kind == kind).all()}
    first_run = not rows
    live_ns: Set[str] = {ns for (ns, _), r in rows.items() if r.deleted_at is None}
    last_seen = max((r.last_seen_at for r in rows.values() if r.last_seen_at), default=None)

    parsed = [p for p in (normalize_policy(i, kind) for i in items) if p]
    stats["fetched"] = len(parsed)
    seen: Set[Tuple[str, str]] = set()

    for p in parsed:
        k = (p["namespace"], p["name"])
        seen.add(k)
        row = rows.get(k)
        change: Optional[str] = None
        if row is None:
            change = CHANGE_CREATED
            row = NetpolState(kind=kind, namespace=p["namespace"], name=p["name"],
                              spec_hash=p["spec_hash"], first_seen_at=now)
            db.add(row)
            rows[k] = row
        elif row.spec_hash != p["spec_hash"]:
            change = CHANGE_CREATED if row.deleted_at is not None else CHANGE_UPDATED
        elif row.deleted_at is not None:
            stats["recreated_same_spec"] += 1
        else:
            stats["unchanged"] += 1
        prev_summary = row.summary if change == CHANGE_UPDATED else None
        row.spec_hash = p["spec_hash"]
        row.resource_version = p["resource_version"]
        row.generation = p["generation"] if isinstance(p["generation"], int) else None
        row.summary = p
        row.last_seen_at = now
        row.deleted_at = None
        if change is None:
            continue
        summary = dict(p)
        if prev_summary:
            summary["previous"] = {
                "order": prev_summary.get("order"),
                "actions": prev_summary.get("actions"),
                "ns_selector": prev_summary.get("ns_selector"),
            }
        db.add(NetpolChange(
            ts=now if first_run else _event_ts(p, lo=last_seen, now=now),
            observed_at=now, kind=kind, namespace=p["namespace"], name=p["name"],
            change=change, effect=effect_of(change, p),
            resource_version=p["resource_version"],
            generation=p["generation"] if isinstance(p["generation"], int) else None,
            order=p.get("order"), actions=p.get("actions"),
            baseline=first_run,
            # Namespaced-политика в namespace, где до этого тика живых политик
            # этого вида не было: появилась вместе со стендом.
            new_namespace=bool(p["namespace"]) and not first_run and p["namespace"] not in live_ns,
            summary=summary,
        ))
        stats["baseline" if first_run else change] += 1

    # Пустой успешный ответ при непустом состоянии — не «все политики
    # удалены»: странный ответ API бывает, а массовое удаление — событие,
    # которое лучше пропустить, чем выдумать.
    live = [k for k, r in rows.items() if r.deleted_at is None and k not in seen]
    if parsed or not live:
        for k in live:
            row = rows[k]
            row.deleted_at = now
            p = row.summary if isinstance(row.summary, dict) else {
                "kind": kind, "namespace": k[0], "name": k[1]}
            db.add(NetpolChange(
                ts=now, observed_at=now, kind=kind, namespace=k[0], name=k[1],
                change=CHANGE_DELETED, effect=effect_of(CHANGE_DELETED, p),
                resource_version=row.resource_version, generation=row.generation,
                order=p.get("order"), actions=p.get("actions"), baseline=False,
                new_namespace=False, summary=p,
            ))
            stats["deleted"] += 1
    return stats


def _retention(db: Session, *, now: datetime, days: int) -> Dict[str, int]:
    cutoff = now - timedelta(days=max(1, days))
    ch = db.query(NetpolChange).filter(NetpolChange.ts < cutoff).delete(synchronize_session=False)
    st = (db.query(NetpolState)
          .filter(NetpolState.deleted_at.isnot(None), NetpolState.deleted_at < cutoff)
          .delete(synchronize_session=False))
    return {"purged_changes": int(ch or 0), "purged_state": int(st or 0)}


def sync_netpols(db: Session, *, kinds: Optional[List[str]] = None,
                 retention_days: int = 30, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Все включённые виды. stats: policies_fetched, события по видам, skipped."""
    now = now or datetime.utcnow()
    keys = kinds if kinds is not None else list(RESOURCES)
    out: Dict[str, Any] = {"policies_fetched": 0, "kinds_ok": 0, "kinds_failed": 0,
                           "events": 0, "by_kind": {}}
    failures: List[str] = []
    for key in keys:
        _kind, resource, namespaced = RESOURCES[key]
        try:
            items = _kubectl_list(resource, namespaced)
        except NetpolFetchError as e:
            log.warning("netpol_sync.fetch_failed kind=%s err=%s — вид пропущен", key, e)
            failures.append(f"{key}: {e}"[:200])
            out["kinds_failed"] += 1
            continue
        stats = sync_kind(db, key, items, now=now)
        out["by_kind"][key] = stats
        out["kinds_ok"] += 1
        out["policies_fetched"] += stats["fetched"]
        out["events"] += sum(stats[c] for c in ("created", "updated", "deleted"))
    out.update(_retention(db, now=now, days=retention_days))
    db.commit()
    if failures:
        out["failures"] = failures
    if keys and not out["kinds_ok"]:
        out["skipped"] = "; ".join(failures)[:300] or "нет видов"
    log.info("netpol_sync.done fetched=%d events=%d ok=%d failed=%d",
             out["policies_fetched"], out["events"], out["kinds_ok"], out["kinds_failed"])
    return out


def main() -> None:  # pragma: no cover - ручной прогон
    from app.config import settings
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        print(json.dumps(sync_netpols(
            db, kinds=enabled_kinds(settings.KG_NETPOL_KINDS),
            retention_days=settings.KG_NETPOL_RETENTION_DAYS,
        ), ensure_ascii=False, indent=2, default=str))
    finally:
        db.close()


if __name__ == "__main__":  # pragma: no cover
    main()
