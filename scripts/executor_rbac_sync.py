#!/usr/bin/env python3
"""Автовыдача прав записи copilot-executor новым стендам.

Тот же RoleBinding, что раздаёт руками scripts/grant_executor_squads.sh:
`sre-ai-remediate` → SA `sre-ai-executor` (ns sre-ai) со ссылкой на ClusterRole
`sre-ai-remediate`, в каждом namespace под TARGET_NS_RE. Скрипт запускался
разово, и стенд, созданный позже, прав не получал: 17.12.2026 привязка была в
10 namespace из 107. Здесь — то же самое по расписанию (CronJob
k8s/executor-rbac-sync.yaml, свой SA с минимальными правами).

Только добавляет. Не удаляет и не правит чужое: RoleBinding с этим именем, но
с другим roleRef/subjects — отчёт, не исправление (у SA нет update/delete).
Со сносом стенда его RoleBinding уходит вместе с namespace.

Без аргументов — план (ничего не меняет). `--apply` — создать недостающие.
Код выхода: 0 — всё на месте/создано, 1 — kubectl ответил пусто или часть
не создалась (Job упадёт и будет виден).

Переменные: TARGET_NS_RE, SA_NS (sre-ai), KUBECTL (kubectl).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

NAME = "sre-ai-remediate"
SA = "sre-ai-executor"
DEFAULT_RE = r"^squad-[0-9]+-(shared|island[0-9]+)$"
#: Сюда запись не выдаётся никогда, что бы ни сказал TARGET_NS_RE.
DENY_RE = re.compile(r"^(prod|preprod|preupdate|kube|dr-drill)-|^(sre-ai|default|statics|tools)$")

Runner = Callable[[Sequence[str], Optional[str]], Tuple[int, str, str]]


def run_kubectl(args: Sequence[str], stdin: Optional[str] = None) -> Tuple[int, str, str]:
    kubectl = os.environ.get("KUBECTL", "kubectl")
    p = subprocess.run([kubectl, *args], input=stdin, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def binding(namespace: str, sa_ns: str) -> Dict:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": NAME,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/part-of": "sre-ai-copilot",
                "app.kubernetes.io/managed-by": "executor-rbac-sync",
            },
        },
        "subjects": [{"kind": "ServiceAccount", "name": SA, "namespace": sa_ns}],
        "roleRef": {"kind": "ClusterRole", "name": NAME, "apiGroup": "rbac.authorization.k8s.io"},
    }


def _binding_ok(rb: Dict, sa_ns: str) -> bool:
    ref = rb.get("roleRef") or {}
    subjects = rb.get("subjects") or []
    return (
        ref.get("kind") == "ClusterRole" and ref.get("name") == NAME
        and len(subjects) == 1
        and subjects[0].get("kind") == "ServiceAccount"
        and subjects[0].get("name") == SA
        and subjects[0].get("namespace") == sa_ns
    )


def plan(run: Runner, target_re: str, sa_ns: str) -> Dict[str, List[str]]:
    """{'targets', 'missing', 'present', 'mismatch'} — по ответу kubectl."""
    rx = re.compile(target_re)
    rc, out, err = run(["get", "namespaces", "-o", "json"], None)
    if rc != 0:
        raise RuntimeError(f"kubectl get namespaces: {err.strip()[:300]}")
    names = sorted(
        item["metadata"]["name"] for item in json.loads(out or "{}").get("items") or []
        if item.get("metadata", {}).get("name")
        and not item["metadata"].get("deletionTimestamp")
    )
    targets = [n for n in names if rx.search(n) and not DENY_RE.search(n)]
    rc, out, err = run(
        ["get", "rolebindings", "--all-namespaces",
         "--field-selector", f"metadata.name={NAME}", "-o", "json"], None,
    )
    if rc != 0:
        raise RuntimeError(f"kubectl get rolebindings: {err.strip()[:300]}")
    existing = {
        rb["metadata"]["namespace"]: rb
        for rb in json.loads(out or "{}").get("items") or []
    }
    result: Dict[str, List[str]] = {"targets": targets, "missing": [], "present": [], "mismatch": []}
    for ns in targets:
        rb = existing.get(ns)
        if rb is None:
            result["missing"].append(ns)
        elif _binding_ok(rb, sa_ns):
            result["present"].append(ns)
        else:
            result["mismatch"].append(ns)
    return result


def apply(run: Runner, missing: Sequence[str], sa_ns: str) -> Tuple[List[str], List[str]]:
    created, failed = [], []
    for ns in missing:
        rc, _, err = run(["create", "-f", "-"], json.dumps(binding(ns, sa_ns)))
        if rc == 0 or "AlreadyExists" in err:
            created.append(ns)
        else:
            failed.append(ns)
            print(f"  НЕ создан в {ns}: {err.strip()[:200]}", file=sys.stderr)
    return created, failed


def main(argv: Sequence[str], run: Runner = run_kubectl) -> int:
    mode = argv[0] if argv else "plan"
    if mode not in ("plan", "--apply"):
        print("Использование: executor_rbac_sync.py [--apply]", file=sys.stderr)
        return 2
    target_re = os.environ.get("TARGET_NS_RE") or DEFAULT_RE
    sa_ns = os.environ.get("SA_NS") or "sre-ai"
    try:
        p = plan(run, target_re, sa_ns)
    except (RuntimeError, ValueError) as e:
        print(f"Ошибка чтения кластера: {e}", file=sys.stderr)
        return 1
    if not p["targets"]:
        # kubectl иногда отдаёт пустой список — это не «стендов нет».
        print("Ни одного namespace стенда — kubectl вернул пусто? Ничего не делаю.", file=sys.stderr)
        return 1
    print(f"Стендов: {len(p['targets'])}, привязка есть: {len(p['present'])}, "
          f"нет: {len(p['missing'])}, чужая под тем же именем: {len(p['mismatch'])}")
    for ns in p["mismatch"]:
        print(f"  RoleBinding {NAME} в {ns} не тот (roleRef/subjects) — не трогаю, проверь руками")
    if mode == "plan":
        for ns in p["missing"]:
            print(f"  создам: {ns}")
        return 0
    created, failed = apply(run, p["missing"], sa_ns)
    print(f"Создано: {len(created)}, ошибок: {len(failed)}")
    for ns in created:
        print(f"  выдано: {ns}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
