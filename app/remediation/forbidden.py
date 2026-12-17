"""Отказ RBAC (Forbidden/403) у executor-а — отдельный исход, понятным текстом.

Права записи executor получает по одному namespace: RoleBinding
`sre-ai-remediate` на SA `sre-ai-executor` (k8s/executor-rbac-sync.yaml раздаёт
их стендам). Стенд без привязки отвечает kubectl-у
`Error from server (Forbidden): … cannot patch resource …`, и раньше это
выглядело как «dry-run не прошёл» / «kubectl упал» с английским stderr — не
понять, что чинить надо права, а не цель.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

__all__ = ["NO_PERMISSION", "is_forbidden", "result_forbidden", "no_permission_text"]

#: Ключ исхода/отказа (`no_permission:<namespace>`).
NO_PERMISSION = "no_permission"

# kubectl: `Error from server (Forbidden): deployments.apps "x" is forbidden:
# User "system:serviceaccount:…" cannot patch resource …`. Guard кода
# («forbidden by security policy») сюда не попадает: там нет ни `(Forbidden)`,
# ни `cannot <verb> resource`.
_FORBIDDEN_RE = re.compile(
    r"\(Forbidden\)|is forbidden: User \".*\" cannot \w+ resource|\b403\b.*Forbidden",
    re.IGNORECASE | re.DOTALL,
)


def is_forbidden(*texts: Any) -> bool:
    return any(isinstance(t, str) and _FORBIDDEN_RE.search(t) for t in texts)


def result_forbidden(result: Optional[Mapping[str, Any]]) -> bool:
    """Результат execute_intent / dry-run — отказ RBAC."""
    if not isinstance(result, Mapping) or result.get("success"):
        return False
    return is_forbidden(result.get("stderr"), result.get("error"), result.get("stdout"))


def no_permission_text(namespace: Optional[str]) -> str:
    ns = f"`{namespace}`" if namespace else "этом namespace"
    return (
        f"🔒 У исполнителя нет прав на запись в {ns} (Forbidden): RoleBinding "
        "`sre-ai-remediate` для SA `sre-ai-executor` не выдан. Стендам права "
        "раздаёт CronJob `executor-rbac-sync`; вне стендов их нет намеренно. "
        "kubectl не изменил ничего."
    )
