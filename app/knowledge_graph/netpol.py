"""Сетевые политики: разбор объекта, селекторы namespace и покрытие.

Чистые функции без I/O. Их зовут синк `k8s_netpol_sync` (что записать в
граф), правило `NetworkPolicyRule` (покрывает ли изменение namespace
инцидента) и лента инцидента.

ЗАЧЕМ. По TICKET-19727 межнеймспейсный трафик непрода сначала наблюдается
GlobalNetworkPolicy в режиме Log, потом Log заменяется на Deny по классам.
После этого таймаут или connection refused выглядит как падение сервиса,
хотя его режет политика, изменённая час назад. Граф должен знать, что и
когда менялось, а правило — честно отличать «режет» от «только пишет в лог».

Что поддержано:

  * Calico GlobalNetworkPolicy и NetworkPolicy (`crd.projectcalico.org/v1`):
    order, типы, правила ingress/egress с action и namespaceSelector пиров;
  * k8s NetworkPolicy (`networking.k8s.io/v1`): политика изолирует
    выбранные поды своего namespace — всё, что не разрешено явно, режется.

Селектор Calico разбирается только в части имени namespace
(`projectcalico.org/name`, `kubernetes.io/metadata.name`): ==, !=, in,
not in, starts with, ends with, contains, has(), all(), !, &&, ||, скобки.
Всё остальное (метки namespace, которых граф не знает) — «неизвестно»:
трёхзначная логика, и неизвестное покрытие не считается покрытием. Лучше
промолчать, чем приписать отказ чужой политике.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

KIND_GNP = "GlobalNetworkPolicy"
KIND_CALICO_NP = "CalicoNetworkPolicy"
KIND_K8S_NP = "NetworkPolicy"

#: Действия, которые реально режут трафик. Log только пишет в журнал, Allow
#: и Pass пропускают дальше.
ACTION_DENY = "Deny"
ACTION_LOG = "Log"
ACTION_ALLOW = "Allow"
ACTION_PASS = "Pass"

#: Эффект изменения политики — то, что читает правило.
EFFECT_DENY = "deny"          # Calico-политика с Deny-правилами создана/изменена
EFFECT_ISOLATE = "isolate"    # k8s NetworkPolicy создана/изменена: изоляция подов
EFFECT_LOG_ONLY = "log_only"  # без Deny: Log/Allow/Pass — наблюдение, не режет
EFFECT_REMOVED = "removed"    # политика удалена
#: Эффекты, которые могут резать трафик.
CUTTING_EFFECTS = frozenset({EFFECT_DENY, EFFECT_ISOLATE})

CHANGE_CREATED = "created"
CHANGE_UPDATED = "updated"
CHANGE_DELETED = "deleted"

_NS_LABELS = ("projectcalico.org/name", "kubernetes.io/metadata.name")


# ── селектор Calico ───────────────────────────────────────────────────────────


class SelectorError(ValueError):
    """Селектор не разобран — покрытие неизвестно."""


_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<str>'[^']*'|\"[^\"]*\")"
    r"|(?P<op>==|!=|&&|\|\||!|\(|\)|\{|\}|,)"
    r"|(?P<word>[A-Za-z0-9_./-]+(?:\(\))?)"
    r")"
)


def _tokenize(expr: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    pos = 0
    expr = expr.strip()
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m or m.end() == pos:
            raise SelectorError(f"не разобран селектор у позиции {pos}")
        pos = m.end()
        if m.group("str") is not None:
            out.append(("str", m.group("str")[1:-1]))
        elif m.group("op") is not None:
            out.append(("op", m.group("op")))
        elif m.group("word") is not None:
            out.append(("word", m.group("word")))
        # хвостовые пробелы съедены \s*
    return out


class _Parser:
    """Рекурсивный спуск: or → and → unary → primary. Значение — True/False/None."""

    def __init__(self, tokens: List[Tuple[str, str]], ns: str) -> None:
        self.t = tokens
        self.i = 0
        self.ns = ns

    def _peek(self, k: int = 0) -> Optional[Tuple[str, str]]:
        j = self.i + k
        return self.t[j] if j < len(self.t) else None

    def _take(self) -> Tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise SelectorError("неожиданный конец селектора")
        self.i += 1
        return tok

    def _expect(self, kind: str, val: Optional[str] = None) -> str:
        k, v = self._take()
        if k != kind or (val is not None and v != val):
            raise SelectorError(f"ожидали {val or kind}, получили {v}")
        return v

    def parse(self) -> Optional[bool]:
        v = self._or()
        if self._peek() is not None:
            raise SelectorError("лишние токены в селекторе")
        return v

    def _or(self) -> Optional[bool]:
        vals = [self._and()]
        while self._peek() == ("op", "||"):
            self._take()
            vals.append(self._and())
        if any(v is True for v in vals):
            return True
        if any(v is None for v in vals):
            return None
        return False

    def _and(self) -> Optional[bool]:
        vals = [self._unary()]
        while self._peek() == ("op", "&&"):
            self._take()
            vals.append(self._unary())
        if any(v is False for v in vals):
            return False
        if any(v is None for v in vals):
            return None
        return True

    def _unary(self) -> Optional[bool]:
        if self._peek() == ("op", "!"):
            self._take()
            v = self._unary()
            return None if v is None else not v
        return self._primary()

    def _set(self) -> List[str]:
        self._expect("op", "{")
        items: List[str] = []
        if self._peek() == ("op", "}"):
            self._take()
            return items
        while True:
            items.append(self._expect("str"))
            k, v = self._take()
            if (k, v) == ("op", "}"):
                return items
            if (k, v) != ("op", ","):
                raise SelectorError("ожидали , или } в множестве")

    def _primary(self) -> Optional[bool]:
        tok = self._take()
        if tok == ("op", "("):
            v = self._or()
            self._expect("op", ")")
            return v
        kind, word = tok
        if kind != "word":
            raise SelectorError(f"неожиданный токен {word}")
        if word in ("all()", "global()"):
            return True
        if word == "has":
            # has(label) токенизируется как has ( label )
            self._expect("op", "(")
            label = self._expect("word")
            self._expect("op", ")")
            return True if label in _NS_LABELS else None
        if word.startswith("has(") or word.endswith("()"):
            raise SelectorError(f"функция {word} не поддержана")
        label = word
        known = label in _NS_LABELS
        nxt = self._peek()
        if nxt in (("op", "=="), ("op", "!=")):
            op = self._take()[1]
            val = self._expect("str")
            if not known:
                return None
            return (self.ns == val) if op == "==" else (self.ns != val)
        if nxt == ("word", "in"):
            self._take()
            items = self._set()
            return (self.ns in items) if known else None
        if nxt == ("word", "not") and self._peek(1) == ("word", "in"):
            self._take()
            self._take()
            items = self._set()
            return (self.ns not in items) if known else None
        if nxt in (("word", "starts"), ("word", "ends")) and self._peek(1) == ("word", "with"):
            which = self._take()[1]
            self._take()
            val = self._expect("str")
            if not known:
                return None
            return self.ns.startswith(val) if which == "starts" else self.ns.endswith(val)
        if nxt == ("word", "contains"):
            self._take()
            val = self._expect("str")
            return (val in self.ns) if known else None
        raise SelectorError(f"не поддержан оператор после {label}")


def selector_matches_ns(selector: Optional[str], ns: str) -> Optional[bool]:
    """Матчит ли namespaceSelector Calico namespace `ns`.

    True/False — ответ; None — селектор опирается на метки, которых граф не
    знает, или не разобран. Пустой селектор → None: смысл пустоты зависит от
    места (у GNP — «все», у пира NetworkPolicy — «свой namespace»), это решает
    вызывающий.
    """
    if selector is None or not str(selector).strip():
        return None
    try:
        return _Parser(_tokenize(str(selector)), ns).parse()
    except SelectorError:
        return None


def selector_is_broad(selector: Optional[str]) -> bool:
    """`all()` / `global()` / пусто — селектор не называет namespace."""
    s = (selector or "").strip()
    return s in ("", "all()", "global()")


# ── нормализация объекта ──────────────────────────────────────────────────────


def _peer_summary(peer: Any) -> Dict[str, Any]:
    peer = peer if isinstance(peer, dict) else {}
    out: Dict[str, Any] = {}
    if peer.get("namespaceSelector") is not None:
        out["ns_selector"] = str(peer.get("namespaceSelector"))
    if peer.get("selector") is not None:
        out["selector"] = str(peer.get("selector"))
    if peer.get("nets"):
        out["has_nets"] = True
    return out


def _calico_rules(spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for direction in ("ingress", "egress"):
        for r in spec.get(direction) or []:
            if not isinstance(r, dict):
                continue
            peer_key = "source" if direction == "ingress" else "destination"
            rules.append({
                "dir": direction,
                "action": str(r.get("action") or ""),
                "peer": _peer_summary(r.get(peer_key)),
            })
    return rules


def _spec_hash(spec: Any) -> str:
    raw = json.dumps(spec or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _changed_at(meta: Dict[str, Any]) -> Optional[str]:
    """Последняя правка объекта по managedFields (ISO) или creationTimestamp."""
    times = [str(f.get("time")) for f in meta.get("managedFields") or []
             if isinstance(f, dict) and f.get("time")]
    if times:
        return max(times)
    ts = meta.get("creationTimestamp")
    return str(ts) if ts else None


def normalize_policy(item: Dict[str, Any], kind: str) -> Optional[Dict[str, Any]]:
    """Объект API → компактное описание для графа. None — объект без имени."""
    meta = item.get("metadata") or {}
    name = meta.get("name")
    if not name:
        return None
    spec = item.get("spec") or {}
    namespace = "" if kind == KIND_GNP else str(meta.get("namespace") or "")
    out: Dict[str, Any] = {
        "kind": kind,
        "namespace": namespace,
        "name": str(name),
        "resource_version": str(meta.get("resourceVersion") or ""),
        "generation": meta.get("generation"),
        "created_at": meta.get("creationTimestamp"),
        "changed_at": _changed_at(meta),
        "spec_hash": _spec_hash(spec),
    }
    if kind == KIND_K8S_NP:
        types = list(spec.get("policyTypes") or [])
        if not types:
            types = ["Ingress"] + (["Egress"] if spec.get("egress") else [])
        out.update({
            "order": None,
            "types": types,
            "rules": [],
            "actions": [ACTION_ALLOW],
            "has_deny": False,
            "log_only": False,
            "ns_selector": None,
            "pod_selector": json.dumps(spec.get("podSelector") or {}, sort_keys=True),
            "ingress_rules": len(spec.get("ingress") or []),
            "egress_rules": len(spec.get("egress") or []),
        })
        return out
    rules = _calico_rules(spec)
    actions = sorted({r["action"] for r in rules if r["action"]})
    order = spec.get("order")
    try:
        order = float(order) if order is not None else None
    except (TypeError, ValueError):
        order = None
    has_deny = ACTION_DENY in actions
    out.update({
        "order": order,
        "types": list(spec.get("types") or []),
        "rules": rules,
        "actions": actions,
        "has_deny": has_deny,
        "log_only": not has_deny,
        # Только Log и ничего, что завершает разбор: трафик уйдёт дальше по
        # tier — но если других политик на endpoint нет, конец tier = deny.
        "no_terminal": bool(actions) and set(actions) <= {ACTION_LOG},
        "ns_selector": (str(spec["namespaceSelector"])
                        if spec.get("namespaceSelector") is not None else None),
        "selector": str(spec["selector"]) if spec.get("selector") is not None else None,
    })
    return out


def effect_of(change: str, policy: Dict[str, Any]) -> str:
    """Эффект изменения: режет ли оно трафик в принципе."""
    if change == CHANGE_DELETED:
        return EFFECT_REMOVED
    if policy.get("kind") == KIND_K8S_NP:
        return EFFECT_ISOLATE
    return EFFECT_DENY if policy.get("has_deny") else EFFECT_LOG_ONLY


# ── покрытие namespace ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Coverage:
    """Как политика задевает namespace."""

    role: str          # "source" — трафик ИЗ ns; "target" — трафик В ns
    broad: bool        # покрытие через all()/пустой селектор — ns не назван
    action: str        # действие правила, через которое покрыто
    rule_dir: str      # ingress/egress


def _policy_applies(policy: Dict[str, Any], ns: str) -> Tuple[Optional[bool], bool]:
    """Применяется ли политика к endpoint-ам namespace: (ответ, broad)."""
    kind = policy.get("kind")
    if kind in (KIND_CALICO_NP, KIND_K8S_NP):
        return (policy.get("namespace") == ns), False
    sel = policy.get("ns_selector")
    if selector_is_broad(sel):
        return True, True
    return selector_matches_ns(sel, ns), False


def _peer_matches(policy: Dict[str, Any], peer: Dict[str, Any], ns: str) -> Tuple[Optional[bool], bool]:
    """Матчит ли пир правила namespace: (ответ, broad)."""
    sel = peer.get("ns_selector")
    if sel is None:
        if policy.get("kind") == KIND_CALICO_NP:
            # У namespaced-политики пир без namespaceSelector — свой namespace.
            return (policy.get("namespace") == ns), False
        if peer.get("has_nets") and not peer.get("selector"):
            return False, False  # только CIDR-ы — namespace не задевает
        return True, True
    if selector_is_broad(sel):
        return True, True
    return selector_matches_ns(sel, ns), False


def coverage(policy: Dict[str, Any], ns: str, *, actions: Optional[frozenset] = None) -> List[Coverage]:
    """Чем политика задевает `ns`. `actions` — учитывать только эти действия."""
    if not ns or not isinstance(policy, dict):
        return []
    out: List[Coverage] = []
    applies, applies_broad = _policy_applies(policy, ns)
    if policy.get("kind") == KIND_K8S_NP:
        if applies:
            types = policy.get("types") or []
            if "Ingress" in types:
                out.append(Coverage("target", False, ACTION_ALLOW, "ingress"))
            if "Egress" in types:
                out.append(Coverage("source", False, ACTION_ALLOW, "egress"))
        return out
    for r in policy.get("rules") or []:
        action = r.get("action") or ""
        if actions is not None and action not in actions:
            continue
        direction = r.get("dir")
        # Политика выбирает endpoint-ы ns: egress — ns источник, ingress — цель.
        if applies:
            out.append(Coverage("source" if direction == "egress" else "target",
                                applies_broad, action, direction or ""))
        # Пир правила называет ns: ingress — ns источник, egress — цель.
        pm, pm_broad = _peer_matches(policy, r.get("peer") or {}, ns)
        if pm:
            out.append(Coverage("source" if direction == "ingress" else "target",
                                pm_broad, action, direction or ""))
    return out


def best_coverage(policy: Dict[str, Any], namespaces: List[str], *,
                  actions: Optional[frozenset] = None) -> Optional[Tuple[str, Coverage]]:
    """Самое точное покрытие среди namespace инцидента: явное важнее broad."""
    found: List[Tuple[str, Coverage]] = []
    for ns in namespaces:
        for c in coverage(policy, ns, actions=actions):
            found.append((ns, c))
    if not found:
        return None
    found.sort(key=lambda nc: (nc[1].broad, nc[1].role != "source"))
    return found[0]


def describe_action(policy: Dict[str, Any]) -> str:
    """Человекочитаемое действие для карточки: Deny / Log / изоляция."""
    if policy.get("kind") == KIND_K8S_NP:
        return "изоляция подов (k8s NetworkPolicy)"
    actions = policy.get("actions") or []
    if ACTION_DENY in actions:
        return ACTION_DENY
    if actions:
        return "/".join(actions)
    return "—"


__all__ = [
    "ACTION_DENY", "ACTION_LOG", "CHANGE_CREATED", "CHANGE_DELETED", "CHANGE_UPDATED",
    "CUTTING_EFFECTS", "Coverage", "EFFECT_DENY", "EFFECT_ISOLATE", "EFFECT_LOG_ONLY",
    "EFFECT_REMOVED", "KIND_CALICO_NP", "KIND_GNP", "KIND_K8S_NP", "best_coverage",
    "coverage", "describe_action", "effect_of", "normalize_policy",
    "selector_is_broad", "selector_matches_ns",
]
