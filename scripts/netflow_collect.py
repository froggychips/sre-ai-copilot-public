#!/usr/bin/env python3
"""Снимок фактических сетевых связей кластера по conntrack (TICKET-19745, TICKET-19727).

Запускается CronJob-ом `netflow-collector` (k8s/netflow-collector.yaml) под
своим SA, а не копилотом: exec на 58 нод из воркера копилота — лишнее право
у процесса, который читает тексты алертов и логи.

Что делает за один прогон:

  1. `conntrack -L` в контейнере `calico-node` на каждой ноде (как ручной
     срез TICKET-19727, только TCP и UDP, без фильтра по адресам);
  2. В ТОТ ЖЕ МОМЕНТ — снимок подов в фазе Running (namespace, имя, IP,
     владелец, метки) и ClusterIP сервисов. Только Running: IP завершённых
     Job-подов уже отданы другим подам, и сопоставление по ним даёт ложные
     связи «сквад → чужой сквад» (так было в первом срезе TICKET-19727);
  3. Каждую запись conntrack сопоставляет: src — под-источник, dst — под,
     ответивший на соединение (reply-src, то есть адрес ПОСЛЕ DNAT: Calico
     применяет политику именно к нему), Service — если исходный адрес
     назначения был ClusterIP. Порт — порт пода (после DNAT);
  4. Агрегирует до (workload → workload, Service, протокол, порт) с числом
     соединений и кладёт gzip-JSON в ConfigMap (binaryData `flows.json.gz`).

Адреса в результат НЕ попадают — только namespace/workload/Service/порт. Всё,
что не сопоставилось с Running-подом (ноды, hostNetwork, внешние адреса),
отбрасывается и считается в `dropped`.

Копилот читает ConfigMap Celery-задачей `kg_observed_flows_sync`
(app/knowledge_graph/observed_flows.py).

Только stdlib: скрипт монтируется ConfigMap-ом в образ копилота, как
scripts/executor_rbac_sync.py.

Переменные окружения:
    NETFLOW_CONFIGMAP      имя ConfigMap результата (netflow-snapshot)
    NETFLOW_NAMESPACE      его namespace (sre-ai)
    NETFLOW_CALICO_NS      namespace calico-node (kube-system)
    NETFLOW_CALICO_LABEL   селектор подов calico-node (k8s-app=calico-node)
    NETFLOW_PARALLEL       параллельных exec (8)
    NETFLOW_EXEC_TIMEOUT   таймаут одного exec, с (40)
    DRY_RUN=1              не писать ConfigMap, печатать сводку
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = 1

#: Метки, которые различают поды одного workload-а и только раздувают снимок.
_POD_ONLY_LABELS = frozenset({
    "pod-template-hash", "controller-revision-hash",
    "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index",
    "controller-uid", "job-name", "batch.kubernetes.io/controller-uid",
    "batch.kubernetes.io/job-name", "batch.kubernetes.io/job-completion-index",
    "pod-template-generation",
})

# tcp      6 86399 ESTABLISHED src=A dst=B sport=1 dport=2 src=C dst=D sport=3 dport=4 [ASSURED] ...
# udp      17 29 src=A dst=B sport=1 dport=53 src=C dst=D sport=53 dport=1 mark=0 use=1
_CT_RE = re.compile(
    r"^(?P<proto>tcp|udp)\s+\d+\s+\d+\s+(?:(?P<state>[A-Z_]+)\s+)?"
    r"src=(?P<osrc>\S+)\s+dst=(?P<odst>\S+)\s+sport=\d+\s+dport=(?P<odport>\d+)\s+"
    r"(?:\[UNREPLIED\]\s+)?"
    r"src=(?P<rsrc>\S+)\s+dst=\S+\s+sport=(?P<rsport>\d+)"
)

_JOB_SUFFIX_RE = re.compile(r"-\d{8,}$")


def parse_labels(raw: str) -> Dict[str, str]:
    """`map[app:x tier:y]` (вывод custom-columns) → dict. Значения меток k8s
    не содержат пробелов и двоеточий, ключи — двоеточий, поэтому разбор
    однозначен."""
    raw = raw.strip()
    if not raw.startswith("map[") or not raw.endswith("]"):
        return {}
    out: Dict[str, str] = {}
    for item in raw[4:-1].split():
        k, sep, v = item.partition(":")
        if sep:
            out[k] = v
    return out


def workload_name(pod_name: str, owner_kind: str, owner_name: str, labels: Dict[str, str]) -> Tuple[str, str]:
    """(kind, name) workload-а пода. ReplicaSet → Deployment по
    pod-template-hash; Job с суффиксом-таймстемпом → CronJob."""
    if owner_kind == "ReplicaSet" and owner_name:
        h = labels.get("pod-template-hash")
        if h and owner_name.endswith("-" + h):
            return "Deployment", owner_name[: -len(h) - 1]
        return "ReplicaSet", owner_name
    if owner_kind == "Job" and owner_name:
        if _JOB_SUFFIX_RE.search(owner_name):
            return "CronJob", _JOB_SUFFIX_RE.sub("", owner_name)
        return "Job", owner_name
    if owner_kind and owner_kind != "<none>" and owner_name and owner_name != "<none>":
        return owner_kind, owner_name
    return "Pod", pod_name


def parse_pods(text: str) -> Dict[str, Tuple[str, str, str, Dict[str, str]]]:
    """custom-columns подов → {ip: (ns, kind, workload, labels)}; hostNetwork
    пропускаются (их IP — IP ноды, по нему не различить под)."""
    out: Dict[str, Tuple[str, str, str, Dict[str, str]]] = {}
    for line in text.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        ns, name, ip, hostnet, okind, oname = parts[:6]
        raw_labels = parts[6] if len(parts) > 6 else ""
        if not ip or ip == "<none>" or hostnet == "true":
            continue
        labels = parse_labels(raw_labels)
        kind, wl = workload_name(name, okind, oname, labels)
        clean = {k: v for k, v in labels.items() if k not in _POD_ONLY_LABELS}
        out[ip] = (ns, kind, wl, clean)
    return out


def parse_services(text: str) -> Dict[str, Tuple[str, str]]:
    out: Dict[str, Tuple[str, str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] not in ("None", "<none>", ""):
            out[parts[2]] = (parts[0], parts[1])
    return out


def aggregate(
    conntrack_lines: Iterable[str],
    pods: Dict[str, Tuple[str, str, str, Dict[str, str]]],
    services: Dict[str, Tuple[str, str]],
) -> Tuple[Counter, Dict[str, int]]:
    """Записи conntrack → Counter{(src_key, dst_key, svc_key|None, proto, port): conns}.

    src_key/dst_key = (ns, kind, workload). Записи, у которых одна из сторон
    не Running-под, отбрасываются; соединения workload-а с самим собой — тоже
    (это не связь между сервисами).
    """
    flows: Counter = Counter()
    dropped: Counter = Counter()
    for line in conntrack_lines:
        line = line.strip()
        if not line or not line.startswith(("tcp", "udp")):
            continue  # icmp и пр.: не связь сервисов
        m = _CT_RE.match(line)
        if not m:
            dropped["unparsed"] += 1
            continue
        src = pods.get(m.group("osrc"))
        if src is None:
            dropped["src_not_running_pod"] += 1
            continue
        dst = pods.get(m.group("rsrc"))
        if dst is None:
            dropped["dst_not_running_pod"] += 1
            continue
        if src[:3] == dst[:3]:
            dropped["self"] += 1
            continue
        svc = services.get(m.group("odst"))
        flows[(src[:3], dst[:3], svc, m.group("proto"), int(m.group("rsport")))] += 1
    return flows, dict(dropped)


def build_payload(
    flows: Counter,
    pods: Dict[str, Tuple[str, str, str, Dict[str, str]]],
    *,
    collected_at: str,
    nodes_total: int,
    nodes_failed: List[str],
    dropped: Dict[str, int],
) -> Dict[str, object]:
    """Компактный снимок: таблица workload-ов (с метками первого пода) и
    потоки индексами на неё."""
    labels_of: Dict[Tuple[str, str, str], Dict[str, str]] = {}
    for ns, kind, wl, labels in pods.values():
        labels_of.setdefault((ns, kind, wl), labels)
    wl_index: Dict[Tuple[str, str, str], int] = {}
    svc_index: Dict[Tuple[str, str], int] = {}
    workloads: List[list] = []
    svcs: List[list] = []

    def _wl(key: Tuple[str, str, str]) -> int:
        if key not in wl_index:
            wl_index[key] = len(workloads)
            workloads.append([key[0], key[1], key[2], labels_of.get(key, {})])
        return wl_index[key]

    def _svc(key: Optional[Tuple[str, str]]) -> int:
        if key is None:
            return -1
        if key not in svc_index:
            svc_index[key] = len(svcs)
            svcs.append([key[0], key[1]])
        return svc_index[key]

    rows = [
        [_wl(s), _wl(d), _svc(svc), proto, port, conns]
        for (s, d, svc, proto, port), conns in sorted(flows.items(), key=lambda kv: -kv[1])
    ]
    return {
        "version": SCHEMA_VERSION,
        "collected_at": collected_at,
        "nodes_total": nodes_total,
        "nodes_failed": sorted(nodes_failed),
        "dropped": dropped,
        "workloads": workloads,
        "services": svcs,
        "flows": rows,
    }


def encode_payload(payload: Dict[str, object]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    return base64.b64encode(gzip.compress(raw, mtime=0)).decode()


# ── kubectl ──────────────────────────────────────────────────────────────


def _kubectl(args: List[str], timeout: float = 60.0) -> str:
    out = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout)
    if out.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args[:3])}: {out.stderr.strip()[:300]}")
    return out.stdout


def _conntrack(pod: str, ns: str, timeout: float) -> Optional[str]:
    # Команда фиксирована: ValidatingAdmissionPolicy в k8s/netflow-collector.yaml
    # пропускает exec этого SA только с ровно этим argv.
    try:
        return _kubectl(["-n", ns, "exec", pod, "-c", "calico-node", "--",
                         "conntrack", "-L"], timeout=timeout)
    except Exception as e:  # noqa: BLE001 — нода недоступна: считаем и идём дальше
        print(f"netflow.exec_failed pod={pod} err={type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
        return None


def collect() -> Dict[str, object]:
    calico_ns = os.environ.get("NETFLOW_CALICO_NS", "kube-system")
    calico_label = os.environ.get("NETFLOW_CALICO_LABEL", "k8s-app=calico-node")
    parallel = int(os.environ.get("NETFLOW_PARALLEL", "8"))
    timeout = float(os.environ.get("NETFLOW_EXEC_TIMEOUT", "40"))

    nodes = [
        ln.split()[0] for ln in _kubectl([
            "-n", calico_ns, "get", "pods", "-l", calico_label,
            "--field-selector=status.phase=Running", "-o", "name",
        ]).splitlines() if ln.strip()
    ]
    nodes = [n.split("/", 1)[-1] for n in nodes]
    collected_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as ex:
        dumps = list(ex.map(lambda p: (p, _conntrack(p, calico_ns, timeout)), nodes))
    # Снимок подов сразу после conntrack: окно между ними — секунды, а не
    # часы, как при сопоставлении по графу копилота.
    pods = parse_pods(_kubectl([
        "get", "pods", "-A", "--field-selector=status.phase=Running", "--no-headers",
        "-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,IP:.status.podIP,"
              "HOSTNET:.spec.hostNetwork,OK:.metadata.ownerReferences[0].kind,"
              "ON:.metadata.ownerReferences[0].name,LABELS:.metadata.labels",
    ], timeout=120))
    services = parse_services(_kubectl([
        "get", "svc", "-A", "--no-headers",
        "-o", "custom-columns=NS:.metadata.namespace,NAME:.metadata.name,IP:.spec.clusterIP",
    ]))
    failed = [p for p, d in dumps if d is None]
    lines = (ln for _p, d in dumps if d for ln in d.splitlines())
    flows, dropped = aggregate(lines, pods, services)
    return build_payload(flows, pods, collected_at=collected_at, nodes_total=len(nodes),
                         nodes_failed=failed, dropped=dropped)


def write_configmap(payload: Dict[str, object]) -> None:
    name = os.environ.get("NETFLOW_CONFIGMAP", "netflow-snapshot")
    ns = os.environ.get("NETFLOW_NAMESPACE", "sre-ai")
    manifest = {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": ns,
                     "labels": {"app.kubernetes.io/part-of": "sre-ai-copilot",
                                "app.kubernetes.io/component": "netflow-collector"},
                     "annotations": {"sre-ai/collected-at": str(payload["collected_at"])}},
        "binaryData": {"flows.json.gz": encode_payload(payload)},
    }
    out = subprocess.run(["kubectl", "apply", "-f", "-"], input=json.dumps(manifest),
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(f"kubectl apply configmap: {out.stderr.strip()[:300]}")


def main() -> int:
    payload = collect()
    flows = payload["flows"]
    print(f"netflow.collected at={payload['collected_at']} nodes={payload['nodes_total']} "
          f"failed={len(payload['nodes_failed'])} flows={len(flows)} "  # type: ignore[arg-type]
          f"workloads={len(payload['workloads'])} dropped={payload['dropped']}")  # type: ignore[arg-type]
    if os.environ.get("DRY_RUN") == "1":
        return 0
    write_configmap(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
