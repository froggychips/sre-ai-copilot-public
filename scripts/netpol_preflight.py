#!/usr/bin/env python3
"""Предполётный чек Deny из командной строки (TICKET-19745).

Какие наблюдавшиеся связи перережет политика, если перевести её Log → Deny
(или применить кандидата из файла). Два источника связей:

  * БД копилота (по умолчанию; запуск в поде copilot-worker):
        python scripts/netpol_preflight.py --policy ticket-19727-squad-egress-observe
        python scripts/netpol_preflight.py --all-log
        python scripts/netpol_preflight.py --candidate 13-nonprod-egress-deny.yaml --mode as_is

  * офлайн, без БД — снимок сборщика и выгрузки kubectl:
        kubectl -n sre-ai get cm netflow-snapshot -o jsonpath='{.binaryData.flows\\.json\\.gz}' > snap.b64
        kubectl get globalnetworkpolicies.crd.projectcalico.org -o json > gnp.json
        kubectl get ns -o json > ns.json
        python scripts/netpol_preflight.py --snapshot snap.b64 --policies gnp.json \\
            --namespaces ns.json --policy ticket-19727-squad-egress-observe

Флаг NETPOL_PREFLIGHT_ENABLED нужен только в режиме БД.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _offline(args: argparse.Namespace) -> dict:
    from app.knowledge_graph.netpol_preflight import (Endpoint, Flow,
                                                      run_preflight)
    from app.knowledge_graph.netpol_preflight_runner import (_jsonable,
                                                             parse_candidates)
    from app.knowledge_graph.observed_flows import (snapshot_time,
                                                    decode_snapshot,
                                                    expand_snapshot,
                                                    noise_reason)

    payload = decode_snapshot(Path(args.snapshot).read_text().strip())
    at: datetime = snapshot_time(payload.get("collected_at"))
    flows = [
        Flow(Endpoint(r.src_namespace, r.src_workload, r.src_labels),
             Endpoint(r.dst_namespace, r.dst_workload, r.dst_labels),
             r.dst_service, r.protocol, r.port, last_seen_at=at, seen_count=1)
        for r in expand_snapshot(payload) if noise_reason(r) is None
    ]
    pol = json.loads(Path(args.policies).read_text())
    ns_labels = {}
    if args.namespaces:
        ns_labels = {n["metadata"]["name"]: n["metadata"].get("labels") or {}
                     for n in json.loads(Path(args.namespaces).read_text()).get("items", [])}
    cand = parse_candidates(Path(args.candidate).read_text()) if args.candidate else None
    return _jsonable({"status": "ok", **run_preflight(
        flows, pol.get("items", []), policy=args.policy, mode=args.mode,
        candidates=cand, ns_labels=ns_labels)})


def _from_db(args: argparse.Namespace) -> dict:
    from app.database import SessionLocal
    from app.knowledge_graph.netpol_preflight_runner import run_preflight_from_db

    db = SessionLocal()
    try:
        return run_preflight_from_db(
            db, policy=args.policy, mode=args.mode,
            candidate_yaml=Path(args.candidate).read_text() if args.candidate else None,
            window_days=args.window_days,
        )
    finally:
        db.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--policy", help="имя GNP или ns/имя Calico NetworkPolicy")
    g.add_argument("--all-log", action="store_true", help="все политики с правилами Log (Log → Deny)")
    ap.add_argument("--candidate", help="YAML с политиками-кандидатами")
    ap.add_argument("--mode", choices=("log_to_deny", "as_is"), default="log_to_deny")
    ap.add_argument("--window-days", type=int, default=None)
    ap.add_argument("--snapshot", help="офлайн: base64 gzip снимка netflow-collector")
    ap.add_argument("--policies", help="офлайн: kubectl get globalnetworkpolicies -o json")
    ap.add_argument("--namespaces", help="офлайн: kubectl get ns -o json")
    ap.add_argument("--json", action="store_true", help="полный JSON вместо текста")
    args = ap.parse_args()
    if not (args.policy or args.all_log or args.candidate):
        ap.error("нужен --policy, --all-log или --candidate")
    os.environ.setdefault("LLM_BACKEND", "claude_cli")
    if args.snapshot:
        if not args.policies:
            ap.error("--snapshot требует --policies")
        res = _offline(args)
    else:
        res = _from_db(args)
    if args.json or res.get("status") != "ok":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res["text"])
        for c in res["cut"][:50]:
            svc = f" svc={c['dst_service']}" if c.get("dst_service") else ""
            print(f"  {c['src_namespace']}/{c['src_workload']} → {c['dst_namespace']}/{c['dst_workload']}"
                  f"{svc} {c['port']}/{c['protocol']} · {c['last_seen_at']} · {c['decided_by']}")
        for n in res.get("notes", []):
            print(f"  ! {n}")
    return 0 if res.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
