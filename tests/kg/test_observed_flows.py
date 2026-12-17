"""Наблюдаемые связи: приём снимка, радиус поражения, карточка (TICKET-19745)."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base
from app.knowledge_graph import observed_flows as of
from app.knowledge_graph.blast_radius import blast_radius_v2
from app.knowledge_graph.schema import (NODE_KIND_SERVICE, NODE_KIND_WORKLOAD,
                                        ObservedFlow, ObservedFlowSnapshot,
                                        Service, ServiceEdge)
from app.services.discord.embed_builder import _build_blast_radius_field

NS = "squad-9-shared"
NOW = datetime.utcnow()


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def _payload(at: datetime, flows):
    """flows: [(src_ns, src_wl, dst_ns, dst_wl, svc, proto, port, conns)]"""
    wls, idx, svcs, sidx, rows = [], {}, [], {}, []

    def w(ns, name):
        if (ns, name) not in idx:
            idx[(ns, name)] = len(wls)
            wls.append([ns, "Deployment", name, {"app": name}])
        return idx[(ns, name)]

    def s(ns, name):
        if not name:
            return -1
        if (ns, name) not in sidx:
            sidx[(ns, name)] = len(svcs)
            svcs.append([ns, name])
        return sidx[(ns, name)]

    for sn, sw, dn, dw, svc, proto, port, conns in flows:
        rows.append([w(sn, sw), w(dn, dw), s(dn, svc), proto, port, conns])
    return {"version": 1, "collected_at": at.isoformat() + "Z", "nodes_total": 3,
            "nodes_failed": [], "dropped": {"src_not_running_pod": 4},
            "workloads": wls, "services": svcs, "flows": rows}


@pytest.fixture
def flags(monkeypatch):
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_SYNC_ENABLED", True)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_BLAST_RADIUS_ENABLED", True)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_DROP_DNS", True)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_DROP_SCRAPE", True)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_SCRAPE_NAMESPACES", "monitoring,kube-system")
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_STALE_DAYS", 7)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_MAX_SNAPSHOT_AGE_HOURS", 12)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_RETENTION_DAYS", 30)


# ── приём ────────────────────────────────────────────────────────────────


def test_ingest_counts_snapshots_and_drops_noise(db, flags):
    base = [
        (NS, "bot", NS, "town", "town", "tcp", 8080, 3),
        (NS, "bot", "kube-system", "coredns", "kube-dns", "udp", 53, 9),
        ("monitoring", "vmagent", NS, "town", "", "tcp", 9100, 1),
    ]
    r1 = of.ingest_snapshot(db, _payload(NOW - timedelta(hours=2), base), now=NOW)
    assert r1["status"] == "ingested" and r1["kept"] == 1
    assert r1["dropped"] == {"src_not_running_pod": 4, "dns": 1, "scrape": 1}
    # тот же снимок второй раз — не принимается
    assert of.ingest_snapshot(db, _payload(NOW - timedelta(hours=2), base), now=NOW)["status"] == "already_ingested"
    of.ingest_snapshot(db, _payload(NOW - timedelta(hours=1), base[:1]), now=NOW)
    (f,) = db.query(ObservedFlow).all()
    assert f.seen_count == 2 and f.dst_service == "town" and f.conns_last == 3
    assert f.first_seen_at < f.last_seen_at
    assert db.query(ObservedFlowSnapshot).count() == 2


def test_stale_snapshot_is_refused(db, flags):
    r = of.ingest_snapshot(db, _payload(NOW - timedelta(hours=20), []), now=NOW)
    assert r["status"] == "stale_snapshot"
    assert db.query(ObservedFlowSnapshot).count() == 0


def test_retention_purges_old_flows(db, flags):
    db.add(ObservedFlow(src_namespace=NS, src_workload="old", dst_namespace=NS, dst_workload="town",
                        dst_service="", protocol="tcp", port=1, first_seen_at=NOW - timedelta(days=40),
                        last_seen_at=NOW - timedelta(days=40), seen_count=1, conns_last=1))
    db.commit()
    r = of.ingest_snapshot(db, _payload(NOW - timedelta(minutes=5), [(NS, "bot", NS, "town", "", "tcp", 8080, 1)]), now=NOW)
    assert r["purged"] == 1
    assert [f.src_workload for f in db.query(ObservedFlow).all()] == ["bot"]


def test_sync_disabled_by_default(db, monkeypatch):
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_SYNC_ENABLED", False)
    assert of.sync_observed_flows(db)["status"] == "skipped"


def test_sync_reads_configmap(db, flags, monkeypatch):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        "netflow_collect", Path(__file__).resolve().parents[2] / "scripts" / "netflow_collect.py")
    nc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(nc)  # type: ignore[union-attr]
    blob = nc.encode_payload(_payload(datetime.utcnow() - timedelta(minutes=1),
                                      [(NS, "bot", NS, "town", "town", "tcp", 8080, 2)]))
    monkeypatch.setattr(of, "read_snapshot_configmap", lambda: blob)
    assert of.sync_observed_flows(db)["status"] == "ingested"
    monkeypatch.setattr(of, "read_snapshot_configmap", lambda: None)
    assert of.sync_observed_flows(db)["status"] == "no_snapshot"


# ── радиус поражения ─────────────────────────────────────────────────────


def _node(db, nid, name, kind=NODE_KIND_SERVICE, ns=NS):
    db.add(Service(id=nid, namespace=ns, name=name, node_kind=kind))


def _flow(db, src, dst, *, svc="", days_ago=0.1, seen=5, first_days_ago=10, src_ns=NS, port=8080):
    db.add(ObservedFlow(src_namespace=src_ns, src_workload=src, dst_namespace=NS, dst_workload=dst,
                        dst_service=svc, protocol="tcp", port=port,
                        first_seen_at=NOW - timedelta(days=first_days_ago),
                        last_seen_at=NOW - timedelta(days=days_ago), seen_count=seen, conns_last=2))


def _snapshots(db, days=10):
    for d in range(days, -1, -1):
        db.add(ObservedFlowSnapshot(collected_at=NOW - timedelta(days=d, minutes=5), ingested_at=NOW,
                                    nodes_total=3, nodes_failed=0, flows_total=1, flows_kept=1))


def _graph(db):
    """town (service 1 + workload 2). Конфиг: auth(3) calls town, chat(4) calls town.
    Трафик: auth → town (свежий), web(5) → town (в конфиге нет), chat — 9 дней назад."""
    _node(db, 1, "town")
    _node(db, 2, "town", NODE_KIND_WORKLOAD)
    _node(db, 3, "auth", NODE_KIND_WORKLOAD)
    _node(db, 4, "chat", NODE_KIND_WORKLOAD)
    _node(db, 5, "web", NODE_KIND_WORKLOAD)
    for src in (3, 4):
        db.add(ServiceEdge(src_id=src, dst_id=1, kind="calls", last_seen_at=NOW,
                           extras={"discovery_sources": ["kg_sync/env_vars"]}, discovered_by="kg_sync/env_vars"))
    _flow(db, "auth", "town", svc="town", seen=12)
    _flow(db, "web", "town", seen=3)
    _flow(db, "chat", "town", days_ago=9, seen=1)
    _flow(db, "ingress-nginx", "town", src_ns="cattle-system")
    _flow(db, "ghost", "town")  # нет в графе
    _snapshots(db)
    db.commit()


def test_flag_off_keeps_result_unchanged(db, flags, monkeypatch):
    _graph(db)
    monkeypatch.setattr(settings, "OBSERVED_FLOWS_BLAST_RADIUS_ENABLED", False)
    out = blast_radius_v2(db, NS, "town")
    assert "observed" not in out
    assert {e["service"] for e in out["impact"]} == {"auth", "chat"}
    assert all("observed" not in e for e in out["impact"])


def test_observed_callers_and_discrepancies(db, flags):
    _graph(db)
    out = blast_radius_v2(db, NS, "town")
    imp = {e["service"]: e for e in out["impact"]}
    # web — только по трафику: via=observed, эпистемика «наблюдалось»
    assert imp["web"]["via"] == "observed" and imp["web"]["epistemic"] == "observed"
    # auth найден по конфигу и подтверждён трафиком
    assert imp["auth"]["via"] == "calls"
    assert imp["auth"]["observed"]["seen_count"] == 12
    assert imp["auth"]["observed"]["note"].startswith("наблюдалось 12 раз, последний раз ")
    # ingress-контроллер — не пострадавший
    assert "ingress-nginx" not in imp
    obs = out["observed"]
    assert obs["coverage"]["covers_window"] is True
    assert [e["workload"] for e in obs["traffic_without_config"]] == ["web", "ghost"] or \
        {e["workload"] for e in obs["traffic_without_config"]} == {"web", "ghost"}
    assert [e["service"] for e in obs["config_without_traffic"]] == ["chat"]
    assert obs["config_without_traffic"][0]["last_traffic_at"] is not None
    assert obs["unresolved_callers"] == 1
    # «runtime-наблюдений вызовов нет» больше не говорим
    assert not any("runtime-наблюдений" in u["reason"] for u in out["unknowns"])


def test_no_config_without_traffic_claim_when_coverage_short(db, flags):
    _graph(db)
    db.query(ObservedFlowSnapshot).filter(
        ObservedFlowSnapshot.collected_at < NOW - timedelta(days=2)).delete()
    db.commit()
    out = blast_radius_v2(db, NS, "town")
    assert out["observed"]["config_without_traffic"] == []
    assert any("меньше 7 дн" in u["reason"] for u in out["unknowns"])


def test_stale_snapshots_reported_as_unknown(db, flags):
    _graph(db)
    db.query(ObservedFlowSnapshot).filter(
        ObservedFlowSnapshot.collected_at > NOW - timedelta(days=1)).delete()
    db.commit()
    out = blast_radius_v2(db, NS, "town")
    assert any("не свежие" in u["reason"] for u in out["unknowns"])
    assert out["observed"]["config_without_traffic"] == []


def test_card_shows_traffic_line(db, flags):
    _graph(db)
    field = _build_blast_radius_field(blast_radius_v2(db, NS, "town"))
    assert field is not None
    assert "📡 трафик: 4 вызывающих · без конфига 2 · конфиг без трафика 7д: 1" in field["value"]
    assert "трафик 12×" in field["value"]
