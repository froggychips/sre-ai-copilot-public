"""Предполётный чек Deny: какие НАБЛЮДАВШИЕСЯ связи перережет политика.

TICKET-19745, для шага TICKET-19727 «Log → Deny». Вход — связи из
`kg_observed_flows` (conntrack, сопоставлены с подами в момент сбора) и
политики Calico (`netpol_policies.load_network_policies`). Выход — список
src → dst с последним наблюдением и краткое резюме по классам namespace.

Как считается. Для каждой связи моделируется проход пакета через политики
Calico tier default — так, как это делает felix:

  * egress-политики, выбирающие под-источник, по возрастанию `order`
    (равные — по имени); правила по порядку: `Log` — отметка и дальше,
    `Allow`/`Deny` — конец, `Pass` — конец tier-а;
  * если политики выбрали под, но ни одно правило не закончило разбор —
    `end_of_tier` (Calico в этом случае отбрасывает пакет, если его не
    разрешит k8s NetworkPolicy, которые здесь не моделируются);
  * то же для ingress-политик пода-назначения.

Сценарии (`mode`):
  * `log_to_deny` — у выбранной политики (или у всех, где есть Log) каждое
    правило Log превращается в пару Log + Deny с тем же условием — ровно как
    этап 2 TICKET-19727 и этап 1B TICKET-17991;
  * `as_is` — выбранная политика против кластера без неё (для кандидата
    из файла — против кластера, где её ещё нет или она старая).
Перерезанные = было `allow`, стало `deny`/`end_of_tier`.

Чего не умеем (правило с этим — «не вычислено», связь помечается
`uncertain`, а не угадывается): nets/notNets, serviceAccounts, именованные
порты, http/icmp-условия; k8s NetworkPolicy и profiles; hostNetwork-поды
(их нет в наблюдаемых связях).
"""
from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from app.knowledge_graph.calico_selector import (SelectorError,
                                                 endpoint_labels, matches,
                                                 namespace_labels)

ALLOW = "allow"
DENY = "deny"
END_OF_TIER = "end_of_tier"
NO_POLICY = "no_policy"
PASS = "pass"


class Undetermined(Exception):
    """Условие правила не вычисляется по имеющимся данным."""


@dataclass(frozen=True)
class Endpoint:
    namespace: str
    workload: str
    labels: Dict[str, str]


@dataclass
class Flow:
    src: Endpoint
    dst: Endpoint
    dst_service: str
    protocol: str
    port: int
    last_seen_at: Optional[datetime] = None
    seen_count: int = 0


@dataclass
class Policy:
    name: str
    namespace: Optional[str]  # None — GlobalNetworkPolicy
    order: float
    selector: str
    namespace_selector: str
    types: Tuple[str, ...]
    ingress: List[Dict[str, Any]]
    egress: List[Dict[str, Any]]

    @property
    def display(self) -> str:
        return self.name if self.namespace is None else f"{self.namespace}/{self.name}"

    @property
    def has_log(self) -> bool:
        return any(r.get("action") == "Log" for r in [*self.ingress, *self.egress])


def parse_policy(obj: Dict[str, Any]) -> Policy:
    meta = obj.get("metadata") or {}
    spec = obj.get("spec") or {}
    kind = obj.get("kind") or "GlobalNetworkPolicy"
    ingress = list(spec.get("ingress") or [])
    egress = list(spec.get("egress") or [])
    types = spec.get("types")
    if not types:
        types = ["Ingress"] if ingress or not egress else []
        if egress:
            types.append("Egress")
    order = spec.get("order")
    return Policy(
        name=str(meta.get("name") or "?"),
        namespace=str(meta.get("namespace")) if kind == "NetworkPolicy" and meta.get("namespace") else None,
        order=float(order) if order is not None else math.inf,
        selector=str(spec.get("selector") or ""),
        namespace_selector=str(spec.get("namespaceSelector") or ""),
        types=tuple(types),
        ingress=ingress,
        egress=egress,
    )


def log_to_deny(policy: Policy) -> Policy:
    """Каждое правило Log → Log + Deny с тем же условием."""
    def conv(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        # `_orig_index` — номер правила в исходной политике: в отчёте
        # «правило #3» должно совпадать с YAML, а не со сдвинутым списком.
        out: List[Dict[str, Any]] = []
        for i, r in enumerate(rules):
            out.append({**r, "_orig_index": r.get("_orig_index", i)})
            if r.get("action") == "Log":
                d = copy.deepcopy(r)
                d["action"] = "Deny"
                d["_orig_index"] = r.get("_orig_index", i)
                d["_from_log"] = True
                out.append(d)
        return out
    p = copy.deepcopy(policy)
    p.ingress = conv(p.ingress)
    p.egress = conv(p.egress)
    return p


# ── сопоставление ────────────────────────────────────────────────────────


class _Ctx:
    def __init__(self, ns_labels: Dict[str, Dict[str, str]]) -> None:
        self.ns_labels = ns_labels
        self.warnings: Dict[str, int] = {}

    def nsl(self, ns: str) -> Dict[str, str]:
        return namespace_labels(ns, self.ns_labels.get(ns))

    def warn(self, msg: str) -> None:
        self.warnings[msg] = self.warnings.get(msg, 0) + 1


def _sel(text: str, labels: Dict[str, str]) -> bool:
    try:
        return matches(text, labels)
    except SelectorError as e:
        raise Undetermined(str(e)) from e


def _applies(p: Policy, ep: Endpoint, ctx: _Ctx) -> bool:
    if p.namespace is not None and p.namespace != ep.namespace:
        return False
    if p.namespace is None and p.namespace_selector and not _sel(p.namespace_selector, ctx.nsl(ep.namespace)):
        return False
    return _sel(p.selector, endpoint_labels(ep.namespace, ep.labels))


def _port_in(spec: Sequence[Any], port: int) -> bool:
    for item in spec:
        if isinstance(item, int):
            if item == port:
                return True
            continue
        s = str(item)
        if re.fullmatch(r"\d+", s):
            if int(s) == port:
                return True
        elif re.fullmatch(r"\d+:\d+", s):
            lo, hi = (int(x) for x in s.split(":"))
            if lo <= port <= hi:
                return True
        else:
            raise Undetermined(f"именованный порт {s!r}")
    return False


def _entity(ent: Optional[Dict[str, Any]], ep: Endpoint, port: Optional[int], p: Policy, ctx: _Ctx) -> bool:
    if not ent:
        return True
    for unsupported in ("nets", "notNets", "serviceAccounts", "services"):
        if ent.get(unsupported):
            raise Undetermined(f"условие {unsupported}")
    ns_sel = ent.get("namespaceSelector")
    sel = ent.get("selector")
    if ns_sel is not None:
        if not _sel(str(ns_sel), ctx.nsl(ep.namespace)):
            return False
    elif sel is not None and p.namespace is not None and ep.namespace != p.namespace:
        # namespaced-политика: selector без namespaceSelector — свой namespace.
        return False
    if sel is not None and not _sel(str(sel), endpoint_labels(ep.namespace, ep.labels)):
        return False
    if ent.get("notSelector") and _sel(str(ent["notSelector"]), endpoint_labels(ep.namespace, ep.labels)):
        return False
    if port is not None:
        if ent.get("ports") and not _port_in(ent["ports"], port):
            return False
        if ent.get("notPorts") and _port_in(ent["notPorts"], port):
            return False
    return True


def _proto_ok(rule: Dict[str, Any], proto: str) -> bool:
    def norm(v: Any) -> str:
        return {"6": "tcp", "17": "udp"}.get(str(v), str(v).lower())
    if rule.get("protocol") is not None and norm(rule["protocol"]) != proto.lower():
        return False
    if rule.get("notProtocol") is not None and norm(rule["notProtocol"]) == proto.lower():
        return False
    return True


def _rule_matches(rule: Dict[str, Any], f: Flow, p: Policy, ctx: _Ctx) -> bool:
    for unsupported in ("http", "icmp", "notICMP", "ipVersion"):
        if rule.get(unsupported):
            raise Undetermined(f"условие {unsupported}")
    if not _proto_ok(rule, f.protocol):
        return False
    return (_entity(rule.get("source"), f.src, None, p, ctx)
            and _entity(rule.get("destination"), f.dst, f.port, p, ctx))


@dataclass
class SideVerdict:
    verdict: str
    policy: Optional[str] = None
    rule_index: Optional[int] = None
    logged_by: List[str] = field(default_factory=list)
    uncertain: List[str] = field(default_factory=list)
    from_log: bool = False


def _side(f: Flow, policies: Sequence[Policy], direction: str, ctx: _Ctx) -> SideVerdict:
    ep = f.src if direction == "Egress" else f.dst
    res = SideVerdict(NO_POLICY)
    applied = False
    for p in policies:
        if direction not in p.types:
            continue
        try:
            if not _applies(p, ep, ctx):
                continue
        except Undetermined as e:
            res.uncertain.append(f"{p.display}: {e}")
            ctx.warn(f"{p.display}: селектор политики не вычислен ({e})")
            continue
        applied = True
        rules = p.egress if direction == "Egress" else p.ingress
        for i, rule in enumerate(rules):
            try:
                if not _rule_matches(rule, f, p, ctx):
                    continue
            except Undetermined as e:
                res.uncertain.append(f"{p.display}#{i}: {e}")
                ctx.warn(f"{p.display} правило #{i}: не вычислено ({e})")
                continue
            action = rule.get("action")
            if action == "Log":
                res.logged_by.append(f"{p.display}#{rule.get('_orig_index', i)}")
                continue
            idx = int(rule.get("_orig_index", i))
            if action in ("Allow", "Deny"):
                res.verdict = ALLOW if action == "Allow" else DENY
                res.policy, res.rule_index = p.display, idx
                res.from_log = bool(rule.get("_from_log"))
                return res
            if action == "Pass":
                res.verdict, res.policy, res.rule_index = PASS, p.display, idx
                return res
    res.verdict = END_OF_TIER if applied else NO_POLICY
    return res


@dataclass
class FlowVerdict:
    verdict: str  # allow | deny | end_of_tier
    egress: SideVerdict
    ingress: SideVerdict

    @property
    def decided_by(self) -> Optional[str]:
        for side in (self.egress, self.ingress):
            if side.verdict == DENY:
                suffix = " (Log → Deny)" if side.from_log else ""
                return f"{side.policy} правило #{side.rule_index}{suffix}"
            if side.verdict == END_OF_TIER:
                return "конец tier-а: ни одно правило не разрешило"
        return None


def evaluate(f: Flow, policies: Sequence[Policy], ctx: _Ctx) -> FlowVerdict:
    eg = _side(f, policies, "Egress", ctx)
    ing = _side(f, policies, "Ingress", ctx)
    if DENY in (eg.verdict, ing.verdict):
        v = DENY
    elif END_OF_TIER in (eg.verdict, ing.verdict):
        v = END_OF_TIER
    else:
        v = ALLOW  # allow / pass / no_policy: Calico-политики не режут
    return FlowVerdict(v, eg, ing)


def _ordered(policies: Iterable[Policy]) -> List[Policy]:
    return sorted(policies, key=lambda p: (p.order, p.display))


def ns_class(ns: str) -> str:
    m = re.match(r"(squad|prod|preupdate|preprod)-", ns)
    return f"{m.group(1)}-*" if m else ns


def run_preflight(
    flows: Sequence[Flow],
    policy_objs: Sequence[Dict[str, Any]],
    *,
    policy: Optional[str] = None,
    mode: str = "log_to_deny",
    candidates: Optional[Sequence[Dict[str, Any]]] = None,
    ns_labels: Optional[Dict[str, Dict[str, str]]] = None,
    max_items: int = 500,
) -> Dict[str, Any]:
    """Сравнить проход наблюдавшихся связей «как сейчас» и «после».

    `candidates` — политики из файла (ещё не применённые или новая версия):
    заменяют одноимённые и добавляются к остальным; режим тогда `as_is`
    по ним, если не задан `log_to_deny`.
    """
    if mode not in ("log_to_deny", "as_is"):
        raise ValueError(f"неизвестный режим {mode!r}")
    current = [parse_policy(o) for o in policy_objs]
    cand = [parse_policy(o) for o in (candidates or [])]
    by_name = {p.display: p for p in current}

    if cand:
        targets = [c.display for c in cand]
        baseline = current
        after_map = dict(by_name)
        for c in cand:
            after_map[c.display] = log_to_deny(c) if mode == "log_to_deny" else c
        after = list(after_map.values())
    elif policy:
        if policy not in by_name:
            raise KeyError(f"политика {policy!r} не найдена; есть: {', '.join(sorted(by_name))}")
        targets = [policy]
        if mode == "log_to_deny":
            baseline = current
            after = [log_to_deny(p) if p.display == policy else p for p in current]
        else:
            baseline = [p for p in current if p.display != policy]
            after = current
    else:
        if mode != "log_to_deny":
            raise ValueError("as_is без policy/candidates не определён")
        targets = [p.display for p in current if p.has_log]
        baseline = current
        after = [log_to_deny(p) if p.has_log else p for p in current]

    ctx = _Ctx(ns_labels or {})
    base_sorted, after_sorted = _ordered(baseline), _ordered(after)
    cut: List[Dict[str, Any]] = []
    uncertain = 0
    already_denied = 0
    for f in flows:
        before = evaluate(f, base_sorted, ctx)
        now = evaluate(f, after_sorted, ctx)
        if before.egress.uncertain or before.ingress.uncertain or now.egress.uncertain or now.ingress.uncertain:
            uncertain += 1
        if before.verdict != ALLOW:
            if now.verdict != ALLOW:
                already_denied += 1
            continue
        if now.verdict == ALLOW:
            continue
        cut.append({
            "src_namespace": f.src.namespace, "src_workload": f.src.workload,
            "dst_namespace": f.dst.namespace, "dst_workload": f.dst.workload,
            "dst_service": f.dst_service or None,
            "port": f.port, "protocol": f.protocol,
            "last_seen_at": f.last_seen_at, "seen_count": f.seen_count,
            "verdict": now.verdict, "decided_by": now.decided_by,
        })
    cut.sort(key=lambda c: (c["last_seen_at"] or datetime.min), reverse=True)

    groups: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for item in cut:
        key = (ns_class(item["src_namespace"]), item["dst_namespace"], f"{item['port']}/{item['protocol']}")
        g = groups.setdefault(key, {"src_class": key[0], "dst_namespace": key[1], "port": key[2],
                                    "flows": 0, "dst_workloads": set(), "last_seen_at": None})
        g["flows"] += 1
        g["dst_workloads"].add(item["dst_workload"])
        if item["last_seen_at"] and (g["last_seen_at"] is None or item["last_seen_at"] > g["last_seen_at"]):
            g["last_seen_at"] = item["last_seen_at"]
    summary = sorted(
        ({**g, "dst_workloads": sorted(g["dst_workloads"])} for g in groups.values()),
        key=lambda g: -g["flows"],
    )
    return {
        "mode": mode,
        "targets": targets,
        "policies_total": len(current),
        "flows_considered": len(flows),
        "cut_total": len(cut),
        "cut": cut[:max_items],
        "cut_truncated": len(cut) > max_items,
        "summary": summary,
        "already_denied": already_denied,
        "uncertain_flows": uncertain,
        "warnings": [f"{msg} ×{n}" for msg, n in sorted(ctx.warnings.items())],
        "text": format_text(targets, mode, len(flows), cut, summary, uncertain),
    }


def format_text(targets: Sequence[str], mode: str, considered: int, cut: Sequence[Dict[str, Any]],
                summary: Sequence[Dict[str, Any]], uncertain: int) -> str:
    what = "Log → Deny" if mode == "log_to_deny" else "как есть"
    head = f"Предполётный чек ({what}) для {', '.join(targets) or '—'}: из {considered} наблюдавшихся связей "
    if not cut:
        lines = [head + "не перережет ни одной."]
    else:
        lines = [head + f"перережет {len(cut)}."]
        for g in summary[:10]:
            last = g["last_seen_at"].strftime("%d.%m %H:%M") if g["last_seen_at"] else "—"
            wl = ", ".join(g["dst_workloads"][:3]) + (" …" if len(g["dst_workloads"]) > 3 else "")
            lines.append(f"  {g['src_class']} → {g['dst_namespace']} {g['port']} ({wl}): "
                         f"{g['flows']} связей, последний раз {last}")
    if uncertain:
        lines.append(f"  не вычислено для {uncertain} связей (nets/serviceAccounts/именованные порты)")
    return "\n".join(lines)


def flows_from_db(db: Any, *, since: Optional[datetime]) -> List[Flow]:
    from app.knowledge_graph.schema import ObservedFlow

    q = db.query(ObservedFlow)
    if since is not None:
        q = q.filter(ObservedFlow.last_seen_at >= since)
    return [
        Flow(
            src=Endpoint(r.src_namespace, r.src_workload, dict(r.src_labels or {})),
            dst=Endpoint(r.dst_namespace, r.dst_workload, dict(r.dst_labels or {})),
            dst_service=r.dst_service or "", protocol=r.protocol, port=int(r.port),
            last_seen_at=r.last_seen_at, seen_count=int(r.seen_count or 0),
        )
        for r in q.all()
    ]
