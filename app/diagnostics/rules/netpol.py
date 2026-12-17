"""Гипотеза «соединения режет сетевая политика» (TICKET-19727).

По TICKET-19727 межнеймспейсный трафик непрода сначала только наблюдается
(GlobalNetworkPolicy с action Log), потом Log заменяется на Deny по классам.
С этого момента таймаут или connection refused выглядит как падение
сервиса, хотя трафик режет политика, изменённая час назад.

Правило отвечает только при признаках СЕТЕВОГО отказа — refused / timeout /
reset / no route в тексте алерта и логах, провал blackbox-пробы, Goldpinger,
TargetDown, `upstream connect error`. Без них оно молчит (нет факта вовсе):
политика не объясняет OOM или ошибку миграции, и пустой ✗ в каждом
инциденте только шумел бы.

Исходы при сетевом отказе:

  * FOUND (INFERRED) — в окне до начала инцидента (по умолчанию 2 ч)
    создана или изменена политика, которая ЯВНО покрывает namespace
    инцидента Deny-правилом (Calico) или изоляцией (k8s NetworkPolicy):
    селектор политики или пира правила называет namespace, а не `all()`.
    Calico Deny — 0.7, k8s NetworkPolicy — 0.5 (она режет всё
    неразрешённое, но разрешённое обычно и так покрыто);
  * ABSENT — источник жив, режущих правок с явным покрытием нет. В
    evidence `observe_only` — правки, которые задевают namespace, но не
    режут (только Log/Allow, удаление) или задевают его лишь через
    `all()`: в карточке это пометка «наблюдение, не режет», а не гипотеза;
  * UNKNOWN — синк политик не пополняет граф или источник упал.

Правки, появившиеся вместе с новым namespace (установка стенда), не
рассматриваются: это не изменение среды, в которой сервис жил.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from app.diagnostics.facts import Fact, FactKind, Verdict
from app.diagnostics.rules.base import Rule
from app.knowledge_graph.epistemic import Epistemic
from app.knowledge_graph.netpol import (ACTION_DENY, CUTTING_EFFECTS,
                                        EFFECT_DENY, best_coverage,
                                        describe_action)

_SOURCE = "netpol_changes"
_PROVENANCE = "kg_netpol_changes"
_DEFAULT_WINDOW_MIN = 120

_CONF_CALICO_DENY = 0.7
_CONF_K8S_ISOLATE = 0.5
_ABSENT_CONFIDENCE = 0.8

#: Сетевой отказ в тексте: алерт, описание, k8s-события, логи.
_NET_TEXT_RE = re.compile(
    r"connection refused|econnrefused|connection reset|econnreset|reset by peer"
    r"|etimedout|ehostunreach|no route to host|host is unreachable|network is unreachable"
    r"|i/o timeout|dial tcp|connect(?:ion)? timed out|connection timeout|connect timeout"
    r"|upstream connect error|context deadline exceeded|timed out|\btimeout\b"
    r"|probe failed|probe_success",
)
#: Семейства алертов, которые сами по себе — сетевой отказ.
_NET_ALERT_RE = re.compile(
    r"^(blackbox|probe|goldpinger|podnetwork|targetdown|endpointdown|.*unreachable"
    r"|.*connectionrefused|.*connecttimeout|.*upstream)",
)


def network_symptoms(ctx: Dict[str, Any]) -> List[str]:
    """Признаки сетевого отказа в наблюдаемых полях ctx (не в прозе модели)."""
    found: List[str] = []
    alertname = str(ctx.get("alertname") or "").lower()
    if alertname and _NET_ALERT_RE.match(alertname):
        found.append(f"alert:{ctx.get('alertname')}")
    hay = Rule.text_haystack(ctx)
    for m in _NET_TEXT_RE.finditer(hay):
        token = m.group(0)
        if token not in found:
            found.append(token)
        if len(found) >= 5:
            break
    return found


def _namespaces(ctx: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for ns in [ctx.get("namespace")] + list(ctx.get("netpol_namespaces") or []):
        if ns and ns not in out:
            out.append(str(ns))
    return out


def _policy_of(ch: Dict[str, Any]) -> Dict[str, Any]:
    p = dict(ch.get("summary") or {})
    for k in ("kind", "namespace", "name", "order", "actions"):
        if p.get(k) is None and ch.get(k) is not None:
            p[k] = ch.get(k)
    return p


def _entry(ch: Dict[str, Any], policy: Dict[str, Any], ns: str, role: str,
           broad: bool) -> Dict[str, Any]:
    return {
        "name": ch.get("name"),
        "namespace": ch.get("namespace") or None,
        "kind": ch.get("kind"),
        "change": ch.get("change"),
        "effect": ch.get("effect"),
        "changed_at": ch.get("ts"),
        "order": ch.get("order"),
        "action": describe_action(policy),
        "covers_namespace": ns,
        "role": role,
        "broad": broad,
    }


class NetworkPolicyRule(Rule):
    name = "NetworkPolicyRule"
    sources = (_SOURCE,)

    def evaluate(self, ctx: Dict[str, Any]) -> List[Fact]:
        # Источник не опрашивался (флаг NETPOL_HYPOTHESIS_ENABLED выключен) —
        # правила нет вовсе.
        if _SOURCE not in ctx:
            return []
        symptoms = network_symptoms(ctx)
        if not symptoms:
            return []
        subject = ctx.get("service") or ctx.get("namespace")
        window = int(ctx.get("netpol_window_min") or _DEFAULT_WINDOW_MIN)

        problem = self.source_problem(ctx, _SOURCE)
        if problem:
            return [Fact.unknown(
                FactKind.NETWORK_POLICY, problem, subject=subject,
                source_rule=self.name, provenance=_PROVENANCE, window_min=window,
                evidence={"symptoms": symptoms},
            )]

        namespaces = _namespaces(ctx)
        cutting: List[Tuple[float, Dict[str, Any]]] = []
        observe: List[Dict[str, Any]] = []
        for ch in ctx.get(_SOURCE) or []:
            if not isinstance(ch, dict) or ch.get("new_namespace"):
                continue
            policy = _policy_of(ch)
            effect = ch.get("effect")
            if effect in CUTTING_EFFECTS:
                actions = frozenset({ACTION_DENY}) if effect == EFFECT_DENY else None
                cov = best_coverage(policy, namespaces, actions=actions)
                if cov is not None and not cov[1].broad:
                    conf = _CONF_CALICO_DENY if effect == EFFECT_DENY else _CONF_K8S_ISOLATE
                    cutting.append((conf, _entry(ch, policy, cov[0], cov[1].role, False)))
                    continue
                if cov is not None:  # только через all() — namespace не назван
                    observe.append(_entry(ch, policy, cov[0], cov[1].role, True))
                    continue
            cov_any = best_coverage(policy, namespaces)
            if cov_any is not None:
                observe.append(_entry(ch, policy, cov_any[0], cov_any[1].role, cov_any[1].broad))

        if cutting:
            # Сильнейший и самый свежий — первым: рендер берёт policies[0].
            cutting.sort(key=lambda ce: str(ce[1].get("changed_at") or ""), reverse=True)
            cutting.sort(key=lambda ce: -ce[0])
            conf = cutting[0][0]
            top = cutting[0][1]
            return [Fact(
                kind=FactKind.NETWORK_POLICY,
                observed=True,
                confidence=conf,
                subject=subject,
                evidence={
                    "policies": [e for _, e in cutting][:5],
                    "observe_only": observe[:5],
                    "symptoms": symptoms,
                    "lookback_minutes": window,
                    "note": ("policy change covers the namespace by selector; whether it "
                             "matches this exact traffic is not proven"),
                },
                source_rule=self.name,
                verdict=Verdict.FOUND.value,
                epistemic=Epistemic.INFERRED.value,
                provenance=f"{_PROVENANCE}/{'calico' if top.get('effect') == EFFECT_DENY else 'k8s'}",
                window_min=window,
            )]

        evidence: Dict[str, Any] = {
            "changes_checked": len(ctx.get(_SOURCE) or []),
            "symptoms": symptoms,
            "lookback_minutes": window,
        }
        if observe:
            evidence["observe_only"] = observe[:5]
        return [Fact(
            kind=FactKind.NETWORK_POLICY,
            observed=False,
            confidence=_ABSENT_CONFIDENCE,
            subject=subject,
            evidence=evidence,
            source_rule=self.name,
            verdict=Verdict.ABSENT.value,
            epistemic=Epistemic.OBSERVED.value,
            provenance=_PROVENANCE,
            window_min=window,
        )]


def policy_line(entry: Dict[str, Any]) -> str:
    """«вероятно, сетевая политика X (изменена HH:MM UTC, действие Deny)»."""
    from app.core.timeutil import parse_ts

    name = entry.get("name") or "?"
    if entry.get("namespace"):
        name = f"{entry['namespace']}/{name}"
    ts = parse_ts(entry.get("changed_at"))
    when = ts.strftime("%d.%m %H:%M UTC") if ts else "?"
    verb = {"created": "создана", "updated": "изменена", "deleted": "удалена"}.get(
        str(entry.get("change") or ""), "изменена")
    return f"`{name}` ({verb} {when}, действие {entry.get('action') or '?'})"


__all__ = ["NetworkPolicyRule", "card_lines", "network_symptoms", "policy_line"]


def card_lines(fact: Any) -> List[str]:
    """Строки поля «🧱 Сетевая политика» карточки по факту NetworkPolicyRule.

    FOUND — «вероятно, сетевая политика …» (до двух), ABSENT с observe_only —
    пометки «наблюдение, не режет». Остальное — пусто (поле не рисуется).
    """
    if getattr(fact, "kind", None) != FactKind.NETWORK_POLICY:
        return []
    ev = getattr(fact, "evidence", None) or {}
    lines: List[str] = []
    if getattr(fact, "observed", False):
        for e in (ev.get("policies") or [])[:2]:
            lines.append(f"• вероятно, сетевая политика {policy_line(e)}")
        symptoms = ev.get("symptoms") or []
        if symptoms:
            lines.append("_признаки сетевого отказа: " + ", ".join(map(str, symptoms[:3])) + "_")
    for e in (ev.get("observe_only") or [])[:2]:
        why = ("задевает namespace только через all() — покрытие не доказано"
               if e.get("broad") and e.get("effect") in CUTTING_EFFECTS
               else "наблюдение, не режет")
        lines.append(f"• ℹ️ {policy_line(e)} — {why}")
    return lines
