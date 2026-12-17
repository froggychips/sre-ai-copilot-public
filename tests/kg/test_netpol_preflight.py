"""Предполётный чек Deny (TICKET-19745) на политиках формы TICKET-19727 / TICKET-17991."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base
from app.knowledge_graph.netpol_preflight import (ALLOW, DENY, END_OF_TIER,
                                                  Endpoint, Flow, _Ctx,
                                                  _ordered, evaluate,
                                                  parse_policy, run_preflight)
from app.knowledge_graph.netpol_preflight_runner import (parse_candidates,
                                                         run_preflight_from_db)
from app.knowledge_graph.schema import ObservedFlow, ObservedFlowSnapshot

T = datetime(2026, 12, 17, 4, 0)
NSN = "projectcalico.org/name"


def _gnp(name, spec):
    return {"apiVersion": "crd.projectcalico.org/v1", "kind": "GlobalNetworkPolicy",
            "metadata": {"name": name}, "spec": spec}


#: Как ticket-19727-squad-egress-observe: Log без финального Allow (order 98).
SQUAD_OBSERVE = _gnp("squad-egress-observe", {
    "order": 98, "types": ["Egress"],
    "namespaceSelector": f"{NSN} starts with 'squad-'",
    "egress": [
        {"action": "Log", "destination": {"namespaceSelector":
            f"!({NSN} starts with 'squad-' || {NSN} starts with 'prod-' || "
            f"{NSN} in {{'kube-system', 'statics', 'cattle-system', 'monitoring', 'infra-2'}})"}},
        {"action": "Log", "destination": {"namespaceSelector": f"{NSN} == 'monitoring'",
                                          "selector": "app.kubernetes.io/name != 'push-gateway'"}},
    ],
})
#: Как ticket-17991-squad-egress-to-prod: Log+Deny в прод, затем Allow (order 100).
SQUAD_TO_PROD = _gnp("squad-egress-to-prod", {
    "order": 100, "types": ["Egress"],
    "namespaceSelector": f"{NSN} starts with 'squad-'",
    "egress": [
        {"action": "Log", "destination": {"namespaceSelector": f"{NSN} starts with 'prod-'"}},
        {"action": "Deny", "destination": {"namespaceSelector": f"{NSN} starts with 'prod-'"}},
        {"action": "Allow"},
    ],
})
#: Ingress-политика с портами и селектором источника (как 104/105).
CH_API = _gnp("ch-backup-api", {
    "order": 104, "types": ["Ingress"],
    "namespaceSelector": f"{NSN} == 'prod-analytics'",
    "selector": "chi == 'wo'",
    "ingress": [
        {"action": "Allow", "protocol": "TCP", "destination": {"ports": [7171]},
         "source": {"namespaceSelector": f"{NSN} == 'monitoring'"}},
        {"action": "Deny", "protocol": "TCP", "destination": {"ports": ["7000:7999"]}},
    ],
})
POLICIES = [SQUAD_OBSERVE, SQUAD_TO_PROD, CH_API]


def _f(sns, swl, dns, dwl, port, dlabels=None, proto="tcp", days=0):
    return Flow(Endpoint(sns, swl, {"app": swl}), Endpoint(dns, dwl, dlabels or {"app": dwl}),
                "", proto, port, last_seen_at=T - timedelta(days=days), seen_count=3)


FLOWS = [
    _f("squad-9-shared", "bot", "squad-9-shared", "town", 8080),            # свой класс
    _f("squad-9-shared", "bot", "monitoring", "push-gateway", 9091,
       {"app.kubernetes.io/name": "push-gateway"}),                         # разрешено матрицей
    _f("squad-9-shared", "bot", "mcp", "tools", 8000),                      # перережет
    _f("squad-9-shared", "bot", "monitoring", "vmagent", 8429,
       {"app.kubernetes.io/name": "vmagent"}, days=1),                      # перережет
    _f("squad-9-shared", "bot", "prod-shared", "town", 8080),               # уже Deny
    _f("monitoring", "vm", "prod-analytics", "ch", 7171, {"chi": "wo"}),
    _f("infra-2", "airflow", "prod-analytics", "ch", 7172, {"chi": "wo"}),  # уже Deny диапазоном
]


def test_evaluate_matches_calico_order():
    pol = _ordered(parse_policy(p) for p in POLICIES)
    ctx = _Ctx({})
    assert evaluate(FLOWS[0], pol, ctx).verdict == ALLOW
    v = evaluate(FLOWS[2], pol, ctx)
    assert v.verdict == ALLOW and v.egress.logged_by == ["squad-egress-observe#0"]
    assert evaluate(FLOWS[4], pol, ctx).verdict == DENY
    assert evaluate(FLOWS[5], pol, ctx).verdict == ALLOW
    assert evaluate(FLOWS[6], pol, ctx).verdict == DENY


def test_log_to_deny_for_one_policy():
    r = run_preflight(FLOWS, POLICIES, policy="squad-egress-observe")
    cut = {(c["dst_namespace"], c["dst_workload"]) for c in r["cut"]}
    assert cut == {("mcp", "tools"), ("monitoring", "vmagent")}
    by = {c["dst_workload"]: c for c in r["cut"]}
    assert by["tools"]["decided_by"] == "squad-egress-observe правило #0 (Log → Deny)"
    assert by["vmagent"]["decided_by"] == "squad-egress-observe правило #1 (Log → Deny)"
    assert r["already_denied"] == 2
    assert r["cut"][0]["dst_workload"] == "tools"  # свежие первыми
    assert r["summary"][0]["src_class"] == "squad-*"
    assert "перережет 2" in r["text"]


def test_all_log_policies():
    r = run_preflight(FLOWS, POLICIES)
    assert set(r["targets"]) == {"squad-egress-observe", "squad-egress-to-prod"}
    assert r["cut_total"] == 2


def test_as_is_candidate_from_yaml_and_end_of_tier():
    cand = """
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata: {name: mcp-ingress-lock}
spec:
  order: 90
  namespaceSelector: projectcalico.org/name == 'mcp'
  types: [Ingress]
  ingress:
  - action: Allow
    source: {namespaceSelector: projectcalico.org/name == 'infra-2'}
---
kind: ConfigMap
apiVersion: v1
metadata: {name: ignored}
"""
    objs = parse_candidates(cand)
    assert [o["metadata"]["name"] for o in objs] == ["mcp-ingress-lock"]
    r = run_preflight(FLOWS, POLICIES, candidates=objs, mode="as_is")
    (c,) = r["cut"]
    assert c["dst_namespace"] == "mcp" and c["verdict"] == END_OF_TIER


def test_unsupported_rule_is_uncertain_not_guessed():
    pol = _gnp("nets", {"order": 1, "types": ["Egress"], "egress": [
        {"action": "Deny", "destination": {"nets": ["10.0.0.0/8"]}}, {"action": "Allow"}]})
    r = run_preflight(FLOWS[:1], [pol], policy="nets", mode="as_is")
    assert r["cut_total"] == 0 and r["uncertain_flows"] == 1
    assert any("nets" in w for w in r["warnings"])


def test_unknown_policy_is_bad_request():
    with pytest.raises(KeyError):
        run_preflight(FLOWS, POLICIES, policy="nope")


# ── обвязка: БД, флаг ────────────────────────────────────────────────────


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def test_runner_disabled_by_default(db, monkeypatch):
    monkeypatch.setattr(settings, "NETPOL_PREFLIGHT_ENABLED", False)
    assert run_preflight_from_db(db)["status"] == "disabled"


def test_runner_reads_flows_from_db(db, monkeypatch):
    monkeypatch.setattr(settings, "NETPOL_PREFLIGHT_ENABLED", True)
    now = datetime.utcnow()
    db.add(ObservedFlow(src_namespace="squad-9-shared", src_workload="bot", dst_namespace="mcp",
                        dst_workload="tools", dst_service="tools", protocol="tcp", port=8000,
                        first_seen_at=now, last_seen_at=now, seen_count=4, conns_last=1,
                        src_labels={"app": "bot"}, dst_labels={"app": "tools"}))
    db.add(ObservedFlowSnapshot(collected_at=now, ingested_at=now, nodes_total=1, nodes_failed=0,
                                flows_total=1, flows_kept=1))
    db.commit()
    r = run_preflight_from_db(db, policy="squad-egress-observe", policy_objs=POLICIES, ns_labels={})
    assert r["status"] == "ok" and r["cut_total"] == 1
    assert isinstance(r["cut"][0]["last_seen_at"], str)  # JSON-готово для Celery
    assert r["cut"][0]["dst_service"] == "tools"
    bad = run_preflight_from_db(db, policy="nope", policy_objs=POLICIES, ns_labels={})
    assert bad["status"] == "bad_request"


# ── источник политик: kg_netpol_state (PR #603) ──────────────────────────


def test_policies_from_netpol_state(db, monkeypatch):
    from app.knowledge_graph import netpol_policies as npp
    from app.knowledge_graph.netpol import KIND_GNP, _spec_hash
    from app.knowledge_graph.schema import NetpolState

    now = datetime.utcnow()
    spec_a = SQUAD_OBSERVE["spec"]
    spec_b = SQUAD_TO_PROD["spec"]
    db.add(NetpolState(kind=KIND_GNP, namespace="", name="squad-egress-observe",
                       spec_hash=_spec_hash(spec_a), summary={"spec": spec_a},
                       first_seen_at=now, last_seen_at=now))
    db.add(NetpolState(kind=KIND_GNP, namespace="", name="squad-egress-to-prod",
                       spec_hash="stale-hash", summary={"actions": ["Allow"]},
                       first_seen_at=now, last_seen_at=now))
    db.add(NetpolState(kind=KIND_GNP, namespace="", name="gone", spec_hash="x", summary={},
                       first_seen_at=now, last_seen_at=now))
    db.add(NetpolState(kind=KIND_GNP, namespace="", name="deleted", spec_hash="x", summary={},
                       first_seen_at=now, last_seen_at=now, deleted_at=now))
    db.commit()
    live = {(KIND_GNP, "", "squad-egress-to-prod"): SQUAD_TO_PROD,
            (KIND_GNP, "", "fresh"): _gnp("fresh", {"order": 1})}
    monkeypatch.setattr(npp, "_live", lambda: live)
    objs, notes = npp.load_network_policies(db)
    names = sorted(o["metadata"]["name"] for o in objs)
    assert names == ["fresh", "squad-egress-observe", "squad-egress-to-prod"]
    assert next(o for o in objs if o["metadata"]["name"] == "squad-egress-to-prod")["spec"] == spec_b
    joined = " ".join(notes)
    assert "squad-egress-to-prod: изменена после последнего синка" in joined
    assert "gone: есть в графе" in joined and "fresh: появилась" in joined
    assert "deleted" not in joined


def test_policies_fallback_when_state_empty(db, monkeypatch):
    from app.knowledge_graph import netpol_policies as npp
    from app.knowledge_graph.netpol import KIND_GNP

    monkeypatch.setattr(npp, "_live", lambda: {(KIND_GNP, "", "squad-egress-observe"): SQUAD_OBSERVE})
    objs, notes = npp.load_network_policies(db)
    assert [o["metadata"]["name"] for o in objs] == ["squad-egress-observe"]
    assert "kg_netpol_state пуст" in notes[0]
