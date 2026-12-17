"""Гипотеза «соединения режет сетевая политика» (TICKET-19727).

Разбор политик и селекторов (app/knowledge_graph/netpol.py), синк в граф
(k8s_netpol_sync), источник контекста инцидента (kg_incident_context),
правило NetworkPolicyRule, строка карточки и событие ленты. kubectl замокан.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.context import kg_incident_context as kgi
from app.database import Base
from app.diagnostics.facts import FactKind, Verdict
from app.diagnostics.rules.netpol import (NetworkPolicyRule, card_lines,
                                          network_symptoms)
from app.knowledge_graph import k8s_netpol_sync as sync
from app.knowledge_graph import netpol as npl
from app.knowledge_graph.schema import NetpolChange, NetpolState

T0 = datetime(2026, 12, 20, 10, 0)
AS_OF = T0.replace(tzinfo=timezone.utc)
M = timedelta(minutes=1)

SQUAD_EGRESS_SEL = (
    "!(projectcalico.org/name starts with 'squad-' || projectcalico.org/name starts with "
    "'prod-' || projectcalico.org/name in {'kube-system', 'statics', 'monitoring'})"
)


@pytest.fixture(autouse=True)
def _cli_backend(monkeypatch):
    monkeypatch.setenv("LLM_BACKEND", "claude_cli")


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def _gnp(name, *, action="Log", ns_sel="projectcalico.org/name starts with 'squad-'",
         dest_sel=SQUAD_EGRESS_SEL, order=98, rv="1", changed="2026-12-20T09:30:00Z"):
    return {
        "metadata": {"name": name, "resourceVersion": rv, "generation": 1,
                     "creationTimestamp": "2026-12-17T05:06:18Z",
                     "managedFields": [{"manager": "kubectl", "time": changed}]},
        "spec": {"order": order, "namespaceSelector": ns_sel, "types": ["Egress"],
                 "egress": [{"action": action,
                             "destination": {"namespaceSelector": dest_sel}}]},
    }


def _k8s_np(ns, name, *, ports=(5432,), changed="2026-12-20T09:30:00Z"):
    return {
        "metadata": {"namespace": ns, "name": name, "resourceVersion": "7", "generation": 1,
                     "creationTimestamp": changed,
                     "managedFields": [{"manager": "helm", "time": changed}]},
        "spec": {"podSelector": {"matchLabels": {"app": "db"}},
                 "policyTypes": ["Ingress"],
                 "ingress": [{"ports": [{"port": p} for p in ports]}]},
    }


# ── селектор ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("ns,expected", [
    ("preprod-shared", True), ("squad-9-shared", False), ("monitoring", False),
    ("prod-island1", False), ("infra-2", True),
])
def test_selector_real_squad_egress(ns, expected):
    assert npl.selector_matches_ns(SQUAD_EGRESS_SEL, ns) is expected


def test_selector_three_valued_unknown_labels():
    # Метки namespace, которых граф не знает, — «неизвестно», а не «нет».
    assert npl.selector_matches_ns("env == 'prod'", "a") is None
    assert npl.selector_matches_ns("env == 'p' || projectcalico.org/name == 'a'", "a") is True
    assert npl.selector_matches_ns("env == 'p' && projectcalico.org/name == 'a'", "b") is False
    assert npl.selector_matches_ns("has(projectcalico.org/name)", "x") is True
    assert npl.selector_matches_ns("all()", "x") is True
    assert npl.selector_matches_ns("projectcalico.org/name not in {'a','b'}", "c") is True
    assert npl.selector_matches_ns("projectcalico.org/name ends with '-shared'", "s-shared")
    assert npl.selector_matches_ns("((broken", "x") is None
    assert npl.selector_matches_ns("", "x") is None


# ── нормализация и покрытие ──────────────────────────────────────────────────


def test_normalize_gnp_log_only_and_deny():
    p = npl.normalize_policy(_gnp("obs"), npl.KIND_GNP)
    assert p["log_only"] and not p["has_deny"] and p["no_terminal"]
    assert p["order"] == 98 and p["changed_at"] == "2026-12-20T09:30:00Z"
    d = npl.normalize_policy(_gnp("obs", action="Deny"), npl.KIND_GNP)
    assert d["has_deny"] and d["spec_hash"] != p["spec_hash"]
    assert npl.effect_of("updated", d) == npl.EFFECT_DENY
    assert npl.effect_of("created", p) == npl.EFFECT_LOG_ONLY
    assert npl.effect_of("deleted", d) == npl.EFFECT_REMOVED


def test_coverage_source_and_target_roles():
    p = npl.normalize_policy(_gnp("x", action="Deny"), npl.KIND_GNP)
    # Политика выбирает endpoint-ы сквада, egress-правило — сквад источник.
    src = npl.coverage(p, "squad-9-shared", actions=frozenset({"Deny"}))
    assert [(c.role, c.broad) for c in src] == [("source", False)]
    # Пир правила называет preprod-shared — он цель.
    dst = npl.coverage(p, "preprod-shared", actions=frozenset({"Deny"}))
    assert [(c.role, c.broad) for c in dst] == [("target", False)]
    # prod-shared ни там, ни там.
    assert npl.coverage(p, "prod-shared") == []


def test_coverage_broad_all_selector():
    p = npl.normalize_policy(_gnp("x", action="Deny", dest_sel="all()"), npl.KIND_GNP)
    cov = npl.coverage(p, "prod-shared", actions=frozenset({"Deny"}))
    assert cov and all(c.broad for c in cov)


def test_k8s_np_covers_own_namespace_only():
    p = npl.normalize_policy(_k8s_np("squad-9-shared", "db"), npl.KIND_K8S_NP)
    assert [c.role for c in npl.coverage(p, "squad-9-shared")] == ["target"]
    assert npl.coverage(p, "squad-8-shared") == []
    assert npl.effect_of("created", p) == npl.EFFECT_ISOLATE


# ── синк ──────────────────────────────────────────────────────────────────────


def test_first_run_is_baseline_then_diff(db):
    st = sync.sync_kind(db, "gnp", [_gnp("a"), _gnp("b")], now=T0)
    db.commit()
    assert st["baseline"] == 2 and st["created"] == 0
    assert all(c.baseline for c in db.query(NetpolChange).all())

    # Тик 2: a → Deny, b удалена, c создана.
    st = sync.sync_kind(db, "gnp", [_gnp("a", action="Deny", rv="2",
                                         changed="2026-12-20T10:05:00Z"),
                                    _gnp("c", changed="2026-12-20T10:07:00Z")],
                        now=T0 + 10 * M)
    db.commit()
    assert (st["updated"], st["created"], st["deleted"]) == (1, 1, 1)
    ev = {c.name: c for c in db.query(NetpolChange).filter(NetpolChange.baseline.is_(False))}
    assert ev["a"].change == "updated" and ev["a"].effect == "deny"
    assert ev["a"].ts == datetime(2026, 12, 20, 10, 5)          # по managedFields
    assert ev["a"].summary["previous"]["actions"] == ["Log"]
    assert ev["b"].change == "deleted" and ev["b"].effect == "removed"
    assert ev["c"].change == "created" and ev["c"].effect == "log_only"


def test_event_ts_clamped_to_tick_window(db):
    sync.sync_kind(db, "gnp", [_gnp("a")], now=T0)
    db.commit()
    # managedFields старше прошлого тика (часы разъехались) — не раньше него.
    sync.sync_kind(db, "gnp", [_gnp("a", action="Deny", changed="2026-12-19T00:00:00Z")],
                   now=T0 + 10 * M)
    db.commit()
    ch = db.query(NetpolChange).filter(NetpolChange.baseline.is_(False)).one()
    assert ch.ts == T0


def test_recreated_with_same_spec_is_not_an_event(db):
    items = [_k8s_np("squad-9-shared", "db")]
    sync.sync_kind(db, "k8s_np", items, now=T0)
    db.commit()
    sync.sync_kind(db, "k8s_np", [_k8s_np("squad-9-shared", "other")], now=T0 + 10 * M)
    db.commit()
    before = db.query(NetpolChange).count()
    # helm переустановил стенд: та же политика с тем же spec.
    st = sync.sync_kind(db, "k8s_np", items + [_k8s_np("squad-9-shared", "other")],
                        now=T0 + 20 * M)
    db.commit()
    assert st["recreated_same_spec"] == 1 and st["created"] == 0
    assert db.query(NetpolChange).count() == before


def test_policy_of_new_namespace_is_flagged(db):
    sync.sync_kind(db, "k8s_np", [_k8s_np("squad-9-shared", "db")], now=T0)
    db.commit()
    sync.sync_kind(db, "k8s_np", [_k8s_np("squad-9-shared", "db"),
                                  _k8s_np("squad-70-shared", "db"),
                                  _k8s_np("squad-9-shared", "db2")], now=T0 + 10 * M)
    db.commit()
    ev = {(c.namespace, c.name): c for c in
          db.query(NetpolChange).filter(NetpolChange.baseline.is_(False))}
    assert ev[("squad-70-shared", "db")].new_namespace is True
    assert ev[("squad-9-shared", "db2")].new_namespace is False


def test_empty_answer_does_not_delete_everything(db):
    sync.sync_kind(db, "gnp", [_gnp("a")], now=T0)
    db.commit()
    st = sync.sync_kind(db, "gnp", [], now=T0 + 10 * M)
    db.commit()
    assert st["deleted"] == 0
    assert db.query(NetpolState).one().deleted_at is None


def test_fetch_failure_skips_kind_without_deletions(db):
    sync.sync_kind(db, "gnp", [_gnp("a")], now=T0)
    db.commit()

    def fake(resource, namespaced):
        if "globalnetworkpolicies" in resource:
            raise sync.NetpolFetchError("Forbidden")
        return []

    with patch.object(sync, "_kubectl_list", side_effect=fake):
        out = sync.sync_netpols(db, kinds=["gnp", "k8s_np"], now=T0 + 10 * M)
    assert out["kinds_failed"] == 1 and out["kinds_ok"] == 1
    assert "skipped" not in out
    assert db.query(NetpolState).one().deleted_at is None


def test_all_kinds_failed_is_skipped(db):
    with patch.object(sync, "_kubectl_list", side_effect=sync.NetpolFetchError("timeout")):
        out = sync.sync_netpols(db, kinds=["gnp"], now=T0)
    assert out["skipped"]


def test_kubectl_list_uses_explicit_group_and_reports_rc():
    proc = SimpleNamespace(returncode=1, stderr="forbidden", stdout="")
    with patch.object(sync, "run_kubectl", return_value=proc) as rk:
        with pytest.raises(sync.NetpolFetchError):
            sync._kubectl_list("globalnetworkpolicies.crd.projectcalico.org", False)
    args = rk.call_args[0][0]
    assert args[:3] == ["kubectl", "get", "globalnetworkpolicies.crd.projectcalico.org"]
    assert "-A" not in args and "--show-managed-fields" in args


def test_retention_purges_old_rows(db):
    db.add(NetpolChange(ts=T0 - timedelta(days=40), observed_at=T0, kind=npl.KIND_GNP,
                        namespace="", name="old", change="created", effect="deny"))
    db.add(NetpolState(kind=npl.KIND_GNP, namespace="", name="gone", spec_hash="x",
                       first_seen_at=T0, last_seen_at=T0,
                       deleted_at=T0 - timedelta(days=40)))
    db.commit()
    with patch.object(sync, "_kubectl_list", return_value=[]):
        out = sync.sync_netpols(db, kinds=["k8s_np"], retention_days=30, now=T0)
    assert out["purged_changes"] == 1 and out["purged_state"] == 1


def test_task_disabled_by_default_is_unavailable(monkeypatch):
    from app.knowledge_graph.source_status import SourceStatus, status_of
    from app.workers import tasks as m

    monkeypatch.setattr(m.settings, "KG_NETPOL_SYNC_ENABLED", False)
    with patch("app.workers.task_lock._redis_client", return_value=None):
        res = m.kg_netpol_sync_task()
    assert status_of(res) is SourceStatus.UNAVAILABLE


def test_task_routed_to_sync_queue():
    from app.workers.tasks import SYNC_QUEUE_TASKS, celery_app
    assert "kg_netpol_sync" in SYNC_QUEUE_TASKS
    assert any(c["task"] == "kg_netpol_sync" for c in celery_app.conf.beat_schedule.values())


# ── источник контекста инцидента ─────────────────────────────────────────────


def _seed_change(db, *, name="ticket-19727-squad-egress", effect="deny", action="Deny",
                 ts=T0 - 30 * M, baseline=False, new_ns=False, fresh=True):
    p = npl.normalize_policy(_gnp(name, action=action), npl.KIND_GNP)
    db.add(NetpolChange(ts=ts, observed_at=ts, kind=npl.KIND_GNP, namespace="", name=name,
                        change="updated", effect=effect, order=p["order"],
                        actions=p["actions"], baseline=baseline, new_namespace=new_ns,
                        summary=p))
    if fresh:
        db.add(NetpolState(kind=npl.KIND_GNP, namespace="", name=name,
                           spec_hash=p["spec_hash"], summary=p, first_seen_at=T0 - 60 * M,
                           last_seen_at=T0 - 5 * M))
    db.commit()


def _ctx(db, *, netpol=True, description="dial tcp: connection refused"):
    res = kgi.build_kg_context(db, namespace="squad-9-shared", service="api",
                               alertname="KubePodCrashLooping", as_of=AS_OF, netpol=netpol)
    ctx = {"namespace": "squad-9-shared", "service": "api", "alertname": "TargetDown",
           "description": description, "source_status": {}}
    return kgi.apply_kg_context(ctx, res.data), res.data


def test_source_absent_when_flag_off(db):
    _seed_change(db)
    ctx, kgc = _ctx(db, netpol=False)
    assert "kg_netpol_changes" not in kgc["sources"]
    assert "netpol_changes" not in ctx
    assert NetworkPolicyRule().run(ctx) == []


def test_source_window_excludes_baseline_and_old(db):
    _seed_change(db, name="fresh")
    _seed_change(db, name="base", baseline=True, fresh=False)
    _seed_change(db, name="old", ts=T0 - 200 * M, fresh=False)
    _seed_change(db, name="future", ts=T0 + 5 * M, fresh=False)
    ctx, kgc = _ctx(db)
    assert [c["name"] for c in ctx["netpol_changes"]] == ["fresh"]
    assert "squad-9-shared" in ctx["netpol_namespaces"]
    assert "[kg_netpol_changes]" in kgi.kg_context_prompt(kgc)


def test_stale_sync_is_unknown_not_absent(db):
    _seed_change(db, fresh=False)   # состояния нет — синк не ходил
    ctx, kgc = _ctx(db)
    assert kgc["sources"]["kg_netpol_changes"]["status"] == "failed"
    facts = NetworkPolicyRule().run(ctx)
    assert len(facts) == 1 and facts[0].verdict == Verdict.UNKNOWN.value


def test_found_end_to_end_through_kg_context(db):
    _seed_change(db)
    ctx, _ = _ctx(db)
    facts = NetworkPolicyRule().run(ctx)
    assert len(facts) == 1
    f = facts[0]
    assert f.verdict == Verdict.FOUND.value and f.kind == FactKind.NETWORK_POLICY
    assert f.epistemic == "inferred" and f.confidence == pytest.approx(0.7)
    top = f.evidence["policies"][0]
    assert top["name"] == "ticket-19727-squad-egress" and top["action"] == "Deny"
    assert top["role"] == "source" and top["covers_namespace"] == "squad-9-shared"


# ── правило без графа ────────────────────────────────────────────────────────


def _change(name, *, effect, action, kind=npl.KIND_GNP, ns="", new_ns=False,
            dest_sel=SQUAD_EGRESS_SEL, ns_sel="projectcalico.org/name starts with 'squad-'"):
    if kind == npl.KIND_K8S_NP:
        p = npl.normalize_policy(_k8s_np(ns, name), kind)
    else:
        p = npl.normalize_policy(_gnp(name, action=action, dest_sel=dest_sel, ns_sel=ns_sel),
                                 kind)
    return {"ts": "2026-12-20T09:30:00+00:00", "kind": kind, "namespace": ns, "name": name,
            "change": "updated", "effect": effect, "order": p.get("order"),
            "actions": p.get("actions"), "new_namespace": new_ns, "summary": p}


def _rule_ctx(changes, *, ns="squad-9-shared", description="upstream connect error",
              alertname="KubePodCrashLooping"):
    return {"namespace": ns, "service": "api", "alertname": alertname,
            "description": description, "netpol_changes": changes,
            "netpol_namespaces": [ns], "source_status": {}}


def test_no_network_symptoms_no_fact():
    ctx = _rule_ctx([_change("x", effect="deny", action="Deny")],
                    description="OOMKilled exit code 137")
    assert NetworkPolicyRule().run(ctx) == []


def test_symptom_detection():
    assert network_symptoms({"alertname": "BlackboxProbeFailed", "description": ""})
    assert network_symptoms({"alertname": "X", "description": "read: connection reset by peer"})
    assert not network_symptoms({"alertname": "KubePodCrashLooping", "description": "exit 1"})


def test_log_only_is_observation_not_hypothesis():
    ctx = _rule_ctx([_change("ticket-19727-squad-egress-observe", effect="log_only", action="Log")])
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.verdict == Verdict.ABSENT.value
    obs = f.evidence["observe_only"]
    assert obs[0]["name"] == "ticket-19727-squad-egress-observe" and obs[0]["action"] == "Log"
    lines = card_lines(f)
    assert len(lines) == 1 and "наблюдение, не режет" in lines[0]


def test_deny_on_other_namespace_is_absent():
    ctx = _rule_ctx([_change("x", effect="deny", action="Deny")], ns="prod-shared")
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.verdict == Verdict.ABSENT.value and "observe_only" not in f.evidence


def test_deny_through_all_selector_is_not_a_hypothesis():
    ctx = _rule_ctx([_change("x", effect="deny", action="Deny", dest_sel="all()",
                             ns_sel="projectcalico.org/name == 'prod-shared'")],
                    ns="squad-9-shared")
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.verdict == Verdict.ABSENT.value
    assert f.evidence["observe_only"][0]["broad"] is True
    assert "покрытие не доказано" in card_lines(f)[0]


def test_new_namespace_policy_ignored():
    ctx = _rule_ctx([_change("db", effect="isolate", action=None, kind=npl.KIND_K8S_NP,
                             ns="squad-9-shared", new_ns=True)])
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.verdict == Verdict.ABSENT.value


def test_k8s_np_isolation_is_weaker_hypothesis():
    ctx = _rule_ctx([_change("db", effect="isolate", action=None, kind=npl.KIND_K8S_NP,
                             ns="squad-9-shared")])
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.verdict == Verdict.FOUND.value and f.confidence == pytest.approx(0.5)
    assert f.provenance == "kg_netpol_changes/k8s"


def test_calico_deny_outranks_k8s_isolation():
    ctx = _rule_ctx([
        _change("db", effect="isolate", action=None, kind=npl.KIND_K8S_NP, ns="squad-9-shared"),
        _change("gnp-deny", effect="deny", action="Deny"),
    ])
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.confidence == pytest.approx(0.7)
    assert f.evidence["policies"][0]["name"] == "gnp-deny"


def test_card_line_and_short_text():
    from app.services.alert_enrichment import _fact_to_short_text

    ctx = _rule_ctx([_change("ticket-19727-squad-egress", effect="deny", action="Deny")])
    (f,) = NetworkPolicyRule().run(ctx)
    lines = card_lines(f)
    assert lines[0] == ("• вероятно, сетевая политика `ticket-19727-squad-egress` "
                        "(изменена 20.12 09:30 UTC, действие Deny)")
    assert "признаки сетевого отказа" in lines[1]
    assert _fact_to_short_text(f).startswith("Вероятно, сетевая политика `ticket-19727")


def test_source_problem_gives_unknown():
    ctx = _rule_ctx([])
    ctx["source_status"] = {"netpol_changes": "kg_netpol_changes недоступен: X"}
    (f,) = NetworkPolicyRule().run(ctx)
    assert f.is_unknown


def test_facts_serialize_for_prompt():
    from app.diagnostics.facts import FactStore

    ctx = _rule_ctx([_change("x", effect="deny", action="Deny")])
    store = FactStore(NetworkPolicyRule().run(ctx))
    text = store.to_prompt_context()
    assert "network_policy" in text
    json.dumps(store.to_dict(), default=str)


# ── лента инцидента ──────────────────────────────────────────────────────────


def test_timeline_shows_covering_change(db, monkeypatch):
    from app.knowledge_graph import incident_timeline as tl
    import app.config as cfg

    monkeypatch.setattr(cfg.settings, "KG_NETPOL_SYNC_ENABLED", True)
    _seed_change(db, name="covering")
    p = npl.normalize_policy(_gnp("other", action="Deny",
                                  ns_sel="projectcalico.org/name == 'prod-shared'",
                                  dest_sel="projectcalico.org/name == 'prod-island1'"),
                             npl.KIND_GNP)
    db.add(NetpolChange(ts=T0 - 20 * M, observed_at=T0, kind=npl.KIND_GNP, namespace="",
                        name="other", change="created", effect="deny", summary=p))
    db.commit()
    evs = tl._netpol_events(db, "squad-9-shared", T0 - 60 * M, T0)
    assert [e["details"]["role"] for e in evs] == ["source"]
    assert "covering" in evs[0]["title"] and evs[0]["kind"] == "netpol_change"

    monkeypatch.setattr(cfg.settings, "KG_NETPOL_SYNC_ENABLED", False)
    assert tl._netpol_events(db, "squad-9-shared", T0 - 60 * M, T0) == []
