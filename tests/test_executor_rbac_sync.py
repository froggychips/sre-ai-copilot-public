"""Автовыдача прав executor стендам: скрипт (план/--apply на mock kubectl) и
минимальные права его SA."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "executor_rbac_sync", _ROOT / "scripts" / "executor_rbac_sync.py")
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


def _ns(*names):
    return json.dumps({"items": [{"metadata": {"name": n}} for n in names]})


def _rb(ns, sa="sre-ai-executor", role="sre-ai-remediate"):
    return {"metadata": {"name": "sre-ai-remediate", "namespace": ns},
            "roleRef": {"kind": "ClusterRole", "name": role},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": "sre-ai"}]}


class FakeKubectl:
    def __init__(self, namespaces, bindings, fail_create=()):
        self.namespaces, self.bindings, self.fail_create = namespaces, bindings, set(fail_create)
        self.calls, self.created = [], []

    def __call__(self, args, stdin=None):
        self.calls.append(list(args))
        if args[:2] == ["get", "namespaces"]:
            return 0, self.namespaces, ""
        if args[:2] == ["get", "rolebindings"]:
            return 0, json.dumps({"items": self.bindings}), ""
        if args[:2] == ["create", "-f"]:
            doc = json.loads(stdin)
            ns = doc["metadata"]["namespace"]
            if ns in self.fail_create:
                return 1, "", "Error from server (Forbidden): nope"
            self.created.append(doc)
            return 0, "created", ""
        raise AssertionError(f"неожиданный вызов kubectl: {args}")


_NAMESPACES = _ns("squad-1-shared", "squad-1-island2", "squad-2-shared", "prod-shared",
                  "prod-island5", "preupdate-shared", "sre-ai", "kube-system", "squad-gd-shared")


def test_plan_changes_nothing_and_lists_missing(capsys):
    k = FakeKubectl(_NAMESPACES, [_rb("squad-1-shared"), _rb("squad-2-shared", sa="other")])
    assert sync.main([], run=k) == 0
    assert k.created == []
    assert all(c[0] == "get" for c in k.calls)
    out = capsys.readouterr().out
    assert "создам: squad-1-island2" in out
    assert "squad-2-shared не тот" in out
    assert "prod" not in out


def test_apply_creates_only_missing_stands():
    k = FakeKubectl(_NAMESPACES, [_rb("squad-1-shared")])
    assert sync.main(["--apply"], run=k) == 0
    assert [d["metadata"]["namespace"] for d in k.created] == ["squad-1-island2", "squad-2-shared"]
    doc = k.created[0]
    assert doc["kind"] == "RoleBinding"
    assert doc["roleRef"] == {"kind": "ClusterRole", "name": "sre-ai-remediate",
                              "apiGroup": "rbac.authorization.k8s.io"}
    assert doc["subjects"] == [{"kind": "ServiceAccount", "name": "sre-ai-executor",
                                "namespace": "sre-ai"}]


def test_deny_list_wins_over_broad_regex(monkeypatch):
    monkeypatch.setenv("TARGET_NS_RE", ".*")
    k = FakeKubectl(_NAMESPACES, [])
    assert sync.main(["--apply"], run=k) == 0
    got = {d["metadata"]["namespace"] for d in k.created}
    assert not {"prod-shared", "prod-island5", "preupdate-shared", "sre-ai", "kube-system"} & got


def test_empty_namespace_list_is_failure_not_noop():
    k = FakeKubectl(_ns(), [])
    assert sync.main(["--apply"], run=k) == 1
    assert k.created == []


def test_partial_failure_fails_the_job():
    k = FakeKubectl(_NAMESPACES, [], fail_create={"squad-2-shared"})
    assert sync.main(["--apply"], run=k) == 1
    assert len(k.created) == 2


def _docs():
    path = _ROOT / "k8s" / "executor-rbac-sync.yaml"
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]


def test_sync_sa_rbac_is_minimal():
    role = next(d for d in _docs() if d["kind"] == "ClusterRole")
    rules = {(tuple(r["apiGroups"]), tuple(r["resources"])): r for r in role["rules"]}
    assert set(rules[(("",), ("namespaces",))]["verbs"]) == {"list"}
    rb = rules[(("rbac.authorization.k8s.io",), ("rolebindings",))]
    assert set(rb["verbs"]) == {"get", "list", "create"}
    bind = rules[(("rbac.authorization.k8s.io",), ("clusterroles",))]
    assert bind["verbs"] == ["bind"]
    assert bind["resourceNames"] == ["sre-ai-remediate"]
    assert len(role["rules"]) == 3


def test_sync_cronjob_uses_own_sa_and_no_binding_for_executor():
    docs = _docs()
    crb = [d for d in docs if d["kind"] == "ClusterRoleBinding"]
    assert [d["roleRef"]["name"] for d in crb] == ["sre-ai-rbac-sync"]
    assert crb[0]["subjects"] == [{"kind": "ServiceAccount", "name": "sre-ai-rbac-sync",
                                   "namespace": "sre-ai"}]
    cj = next(d for d in docs if d["kind"] == "CronJob")
    pod = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == "sre-ai-rbac-sync"
    assert pod["containers"][0]["image"] == ""
