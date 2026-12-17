"""Обвязка предполётного чека: БД + kubectl → `netpol_preflight.run_preflight`.

Зовут Celery-задача `netpol_preflight` и CLI `scripts/netpol_preflight.py`.
Синхронный IO (kubectl, SQL) — только здесь, не в async-хендлерах API.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import yaml
from sqlalchemy.orm import Session

from app.config import settings
from app.knowledge_graph.netpol_policies import (load_namespace_labels,
                                                 load_network_policies)
from app.knowledge_graph.netpol_preflight import flows_from_db, run_preflight
from app.knowledge_graph.observed_flows import coverage


def parse_candidates(text: Optional[str]) -> List[Dict[str, Any]]:
    """YAML (один или несколько документов, или List) → политики Calico."""
    if not text:
        return []
    out: List[Dict[str, Any]] = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict):
            continue
        items = doc.get("items") if doc.get("kind") == "List" else [doc]
        for it in items or []:
            if isinstance(it, dict) and it.get("kind") in ("GlobalNetworkPolicy", "NetworkPolicy") \
                    and str(it.get("apiVersion", "")).startswith(("crd.projectcalico.org", "projectcalico.org")):
                out.append(it)
    return out


def _jsonable(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_jsonable(x) for x in v]
    return v


def run_preflight_from_db(
    db: Session, *, policy: Optional[str] = None, mode: str = "log_to_deny",
    candidate_yaml: Optional[str] = None, window_days: Optional[int] = None,
    policy_objs: Optional[List[Dict[str, Any]]] = None,
    ns_labels: Optional[Dict[str, Dict[str, str]]] = None,
) -> Dict[str, Any]:
    if not settings.NETPOL_PREFLIGHT_ENABLED:
        return {"status": "disabled", "reason": "NETPOL_PREFLIGHT_ENABLED=false"}
    days = window_days if window_days is not None else settings.NETPOL_PREFLIGHT_WINDOW_DAYS
    since = datetime.utcnow() - timedelta(days=days)
    flows = flows_from_db(db, since=since)
    cov = coverage(db, stale_days=days)
    source_notes: List[str] = []
    try:
        if policy_objs is not None:
            objs = policy_objs
        else:
            objs, source_notes = load_network_policies(db)
        labels = ns_labels if ns_labels is not None else load_namespace_labels()
        result = run_preflight(flows, objs, policy=policy, mode=mode,
                               candidates=parse_candidates(candidate_yaml), ns_labels=labels)
    except (KeyError, ValueError) as e:
        return {"status": "bad_request", "error": str(e)}
    except Exception as e:  # noqa: BLE001 — kubectl/парсинг: отчёт об ошибке, не исключение в Celery
        return {"status": "error", "error": f"{type(e).__name__}: {str(e)[:300]}"}
    notes: List[str] = list(source_notes)
    if not flows:
        notes.append("наблюдаемых связей за окно нет — чек ничего не утверждает "
                     "(включён ли OBSERVED_FLOWS_SYNC_ENABLED и CronJob netflow-collector?)")
    elif not cov.fresh:
        notes.append("последний снимок трафика не свежий — список может быть неполным")
    notes.append("conntrack — снимки моментов: редкие связи (бэкапы, cron, кнопки TC) "
                 "видны, только если попали в снимок; это не замена Log-этапа")
    return _jsonable({"status": "ok", "window_days": days, "coverage": cov.as_dict(),
                      "notes": notes, **result})
