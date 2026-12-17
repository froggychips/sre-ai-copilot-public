"""Сборщик conntrack (scripts/netflow_collect.py): разбор и агрегация (TICKET-19745).

Фикстуры обезличены: адреса — частные синтетические, имена — типовые; формат
строк — как в ручном срезе TICKET-19727 (`conntrack -L` в calico-node).
"""
import importlib.util
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("netflow_collect", ROOT / "scripts" / "netflow_collect.py")
nc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nc)  # type: ignore[union-attr]

PODS = "\n".join([
    "squad-9-shared  bot-service-7d9f8c6b5-abcde  10.0.1.10  <none>  ReplicaSet  bot-service-7d9f8c6b5  "
    "map[app:bot-service pod-template-hash:7d9f8c6b5]",
    "squad-9-shared  town-0  10.0.1.11  <none>  StatefulSet  town  "
    "map[app:town controller-revision-hash:town-6b statefulset.kubernetes.io/pod-name:town-0]",
    "monitoring  push-gateway-5c6d7e8f9-xyz12  10.0.2.10  <none>  ReplicaSet  push-gateway-5c6d7e8f9  "
    "map[app.kubernetes.io/name:push-gateway pod-template-hash:5c6d7e8f9]",
    "squad-9-shared  migrate-29001234-q1w2e  10.0.1.12  <none>  Job  migrate-29001234  map[job-name:migrate-29001234]",
    "kube-system  calico-node-a1b2c  10.0.9.1  true  DaemonSet  calico-node  map[k8s-app:calico-node]",
    "statics  lonely  10.0.3.3  <none>  <none>  <none>  <none>",
])
SVCS = "squad-9-shared town 10.96.0.20\nmonitoring push-gateway 10.96.0.30\ndefault kubernetes 10.96.0.1\nx headless None"

CT = [
    # bot → town через ClusterIP (DNAT: reply-src — под town)
    "tcp      6 86399 ESTABLISHED src=10.0.1.10 dst=10.96.0.20 sport=40000 dport=80 "
    "src=10.0.1.11 dst=10.0.1.10 sport=8080 dport=40000 [ASSURED] mark=0 use=1",
    "tcp      6 100 TIME_WAIT src=10.0.1.10 dst=10.96.0.20 sport=40001 dport=80 "
    "src=10.0.1.11 dst=10.0.1.10 sport=8080 dport=40001 [ASSURED] mark=0 use=1",
    # bot → push-gateway напрямую в под
    "tcp      6 30 SYN_SENT src=10.0.1.10 dst=10.0.2.10 sport=40002 dport=9091 [UNREPLIED] "
    "src=10.0.2.10 dst=10.0.1.10 sport=9091 dport=40002 mark=0 use=1",
    # UDP без состояния
    "udp      17 29 src=10.0.1.12 dst=10.0.1.11 sport=5000 dport=5432 "
    "src=10.0.1.11 dst=10.0.1.12 sport=5432 dport=5000 mark=0 use=1",
    # источник — IP не Running-пода (переиспользованный IP завершённого Job)
    "tcp      6 50 ESTABLISHED src=10.0.7.7 dst=10.0.1.11 sport=1 dport=8080 "
    "src=10.0.1.11 dst=10.0.7.7 sport=8080 dport=1 [ASSURED] mark=0 use=1",
    # назначение — нода (apiserver): отбрасывается
    "tcp      6 50 ESTABLISHED src=10.0.1.10 dst=10.96.0.1 sport=2 dport=443 "
    "src=10.0.9.1 dst=10.0.1.10 sport=6443 dport=2 [ASSURED] mark=0 use=1",
    # icmp — не связь сервисов
    "icmp     1 29 src=10.0.1.10 dst=10.0.1.11 type=8 code=0 id=1 src=10.0.1.11 dst=10.0.1.10 type=0 code=0 id=1",
    "tcp      6 битая строка",
]


def test_parse_pods_resolves_workloads_and_skips_hostnetwork():
    pods = nc.parse_pods(PODS)
    assert pods["10.0.1.10"][:3] == ("squad-9-shared", "Deployment", "bot-service")
    assert pods["10.0.1.11"][:3] == ("squad-9-shared", "StatefulSet", "town")
    assert pods["10.0.1.12"][:3] == ("squad-9-shared", "CronJob", "migrate")
    assert pods["10.0.3.3"][:3] == ("statics", "Pod", "lonely")
    assert "10.0.9.1" not in pods  # hostNetwork
    # pod-specific метки вычищены, полезные — остались
    assert pods["10.0.1.11"][3] == {"app": "town"}


def test_aggregate_maps_dnat_backend_and_service():
    flows, dropped = nc.aggregate(CT, nc.parse_pods(PODS), nc.parse_services(SVCS))
    bot = ("squad-9-shared", "Deployment", "bot-service")
    town = ("squad-9-shared", "StatefulSet", "town")
    pg = ("monitoring", "Deployment", "push-gateway")
    assert flows[(bot, town, ("squad-9-shared", "town"), "tcp", 8080)] == 2
    assert flows[(bot, pg, None, "tcp", 9091)] == 1
    assert flows[(("squad-9-shared", "CronJob", "migrate"), town, None, "udp", 5432)] == 1
    assert dropped == {"src_not_running_pod": 1, "dst_not_running_pod": 1, "unparsed": 1}


def test_payload_roundtrip_has_no_addresses():
    pods = nc.parse_pods(PODS)
    flows, dropped = nc.aggregate(CT, pods, nc.parse_services(SVCS))
    payload = nc.build_payload(flows, pods, collected_at="2026-12-17T04:00:00+00:00",
                               nodes_total=3, nodes_failed=["calico-node-x"], dropped=dropped)
    blob = nc.encode_payload(payload)
    from app.knowledge_graph.observed_flows import decode_snapshot, expand_snapshot

    back = decode_snapshot(blob)
    assert "10.0." not in str(back)
    rows = expand_snapshot(back)
    by = {(r.src_workload, r.dst_workload, r.port): r for r in rows}
    r = by[("bot-service", "town", 8080)]
    assert r.dst_service == "town" and r.conns == 2 and r.dst_labels == {"app": "town"}
    assert by[("bot-service", "push-gateway", 9091)].dst_service == ""
    assert sum(Counter(r.protocol for r in rows).values()) == 3
