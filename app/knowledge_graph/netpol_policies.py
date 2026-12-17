"""Список сетевых политик Calico для предполётного чека (TICKET-19745).

Своего синка политик здесь нет. Инвентарь даёт `kg_netpol_state`: его
ведёт `k8s_netpol_sync` (PR #603, TICKET-19746). В нём видно, какие политики
живы, какой у них `spec_hash` и когда их видели в последний раз.

Сырого spec в `kg_netpol_state.summary` сейчас нет: `netpol.normalize_policy`
хранит action-ы и селекторы пиров, но не хранит порты, протокол и
`source`-условия внутри egress-правил. А чеку они нужны: у
ticket-19727-preenv-egress-observe правило для preprod от правила для preupdate
отличается именно `source.namespaceSelector`. Поэтому так:

  * у строки есть `summary["spec"]` (если синк начнёт его хранить) — берём
    оттуда, kubectl не нужен;
  * иначе тело политики дочитывается тем же `_kubectl_list`, что и в синке
    (одни права: `crd.projectcalico.org` get/list в `k8s/base/rbac.yaml`).
    Расхождение `spec_hash` с графом попадает в заметки: значит, политику
    правили после последнего синка, и проверяется её текущая версия.

Если таблица пуста (KG_NETPOL_SYNC_ENABLED выключен), список берётся прямо
из kubectl и об этом пишется заметка.

Синхронный IO — только в Celery-задаче и CLI.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.knowledge_graph.k8s_netpol_sync import RESOURCES, _kubectl_list
from app.knowledge_graph.kubectl_breaker import run_kubectl
from app.knowledge_graph.netpol import KIND_CALICO_NP, KIND_GNP, _spec_hash
from app.knowledge_graph.schema import NetpolState

_CALICO = {KIND_GNP: RESOURCES["gnp"], KIND_CALICO_NP: RESOURCES["calico_np"]}

Key = Tuple[str, str, str]  # (kind графа, namespace, name)


def _api_object(kind: str, namespace: str, name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"name": name}
    if kind == KIND_CALICO_NP:
        meta["namespace"] = namespace
    return {"apiVersion": "crd.projectcalico.org/v1",
            "kind": "NetworkPolicy" if kind == KIND_CALICO_NP else "GlobalNetworkPolicy",
            "metadata": meta, "spec": spec}


def _live() -> Dict[Key, Dict[str, Any]]:
    out: Dict[Key, Dict[str, Any]] = {}
    for kind, (_k, resource, namespaced) in _CALICO.items():
        for item in _kubectl_list(resource, namespaced):
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace") or "") if kind == KIND_CALICO_NP else ""
            out[(kind, ns, str(meta.get("name")))] = item
    return out


def load_network_policies(db: Session) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Политики Calico как объекты API + заметки о расхождениях с графом."""
    rows = (
        db.query(NetpolState)
        .filter(NetpolState.kind.in_(list(_CALICO)), NetpolState.deleted_at.is_(None))
        .all()
    )
    notes: List[str] = []
    out: List[Dict[str, Any]] = []
    need_live = [r for r in rows if not isinstance((r.summary or {}).get("spec"), dict)]
    live = _live() if (need_live or not rows) else {}
    if not rows:
        notes.append("kg_netpol_state пуст (KG_NETPOL_SYNC_ENABLED выключен?) — политики "
                     "прочитаны из кластера напрямую")
        return [_api_object(k[0], k[1], k[2], dict(o.get("spec") or {})) for k, o in live.items()], notes
    seen: set = set()
    for r in rows:
        key: Key = (r.kind, r.namespace or "", r.name)
        seen.add(key)
        stored = (r.summary or {}).get("spec")
        if isinstance(stored, dict):
            out.append(_api_object(*key, spec=stored))
            continue
        obj = live.get(key)
        if obj is None:
            notes.append(f"{r.name}: есть в графе, в кластере уже нет — не учтена")
            continue
        spec = dict(obj.get("spec") or {})
        if _spec_hash(spec) != r.spec_hash:
            notes.append(f"{r.name}: изменена после последнего синка графа — проверена текущая версия")
        out.append(_api_object(*key, spec=spec))
    for key, obj in live.items():
        if key not in seen:
            notes.append(f"{key[2]}: появилась после последнего синка графа — учтена")
            out.append(_api_object(*key, spec=dict(obj.get("spec") or {})))
    return out, notes


def load_namespace_labels() -> Dict[str, Dict[str, str]]:
    """{namespace: labels} для namespaceSelector (list namespaces у SA sre-ai есть)."""
    import json

    proc = run_kubectl(["kubectl", "get", "namespaces", "-o", "json"], timeout=60,
                       operation="get namespaces")
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl get namespaces: {(proc.stderr or '').strip()[:200]}")
    return {
        str((ns.get("metadata") or {}).get("name")): dict((ns.get("metadata") or {}).get("labels") or {})
        for ns in (json.loads(proc.stdout or "{}").get("items") or [])
    }
