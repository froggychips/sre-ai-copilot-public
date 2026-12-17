"""L6: долгоиграющие хроники — набор в Redis, глушение карточки, недельный отчёт."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base
from app.knowledge_graph.populator import upsert_service
from app.knowledge_graph.schema import KGIncident
from app.services import chronic_longterm as cl
from app.services.alert_dedup import Decision, decide_send

NOW = datetime(2026, 12, 17, 12, 0, 0)


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


_seq = [0]


def _inc(db, ns, svc, alertname, opened, resolved=None, severity="warning", noise=False, team=None):
    service = upsert_service(db, namespace=ns, name=svc)
    if team:
        service.team_owner = team
    db.flush()
    _seq[0] += 1
    db.add(KGIncident(
        incident_key=f"{ns}/{svc}@{_seq[0]}", namespace=ns, service_name=svc, service_id=service.id,
        status="resolved" if resolved else "open", severity=severity, opened_at=opened,
        last_alert_at=opened, resolved_at=resolved, alert_count=1, alertnames=[alertname],
        fingerprints=[f"fp{_seq[0]}"], reopened_count=3, noise=noise,
    ))
    db.flush()


def _daily(db, ns, svc, alertname, days, **kw):
    for d in range(days):
        start = NOW - timedelta(days=d, hours=2)
        _inc(db, ns, svc, alertname, start, start + timedelta(minutes=40), **kw)


def test_compute_finds_alert_active_most_days(db):
    _daily(db, "monitoring", "vmagent", "ScrapePoolHasNoTargets", 6, team="infra")
    _daily(db, "prod-island5", "town-worker", "KubePodNotReady", 2)
    out = cl.compute_chronic(db, now=NOW)
    assert [(e.alertname, e.service) for e in out] == [("ScrapePoolHasNoTargets", "vmagent")]
    assert out[0].active_days >= 5 and out[0].incidents == 6


def test_long_open_incident_counts_every_day(db):
    _inc(db, "monitoring", "seq", "SeqStorageNearLimit", NOW - timedelta(days=20))
    out = cl.compute_chronic(db, now=NOW)
    assert len(out) == 1 and out[0].active_days == settings.CHRONIC_LONGTERM_DAYS + 1


def test_critical_and_noise_never_chronic(db):
    _daily(db, "prod-island5", "nats", "NatsJetStreamStreamsLost", 7, severity="critical")
    _daily(db, "squad-1-shared", "pg", "CPUThrottlingHigh", 7, noise=True)
    assert cl.compute_chronic(db, now=NOW) == []


def test_namespace_scope(db, monkeypatch):
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_NAMESPACES", ["prod-island5"])
    _daily(db, "monitoring", "vmagent", "TooManyLogs", 7)
    _daily(db, "prod-island5", "town-worker", "KubePodNotReady", 7)
    out = cl.compute_chronic(db, now=NOW)
    assert [e.namespace for e in out] == ["prod-island5"]


def test_report_has_owner(db):
    _daily(db, "monitoring", "vmagent", "TooManyLogs", 7, team="infra")
    entries = cl.compute_chronic(db, now=NOW)
    cl.attach_owners(db, entries)
    text = cl.format_report(entries, 7, muted=True)
    assert "`TooManyLogs`" in text and "владелец `infra`" in text


class _SyncRedis:
    def __init__(self):
        self.sets: dict = {}

    def delete(self, *keys):
        for k in keys:
            self.sets.pop(k, None)

    def pipeline(self):
        return _Pipe(self)


class _Pipe:
    def __init__(self, r):
        self.r, self.ops = r, []

    def __getattr__(self, name):
        def op(*a):
            self.ops.append((name, a))
            return self
        return op

    def execute(self):
        for name, a in self.ops:
            if name == "delete":
                self.r.delete(*a)
            elif name == "sadd":
                self.r.sets.setdefault(a[0], set()).update(a[1:])
            elif name == "rename":
                self.r.sets[a[1]] = self.r.sets.pop(a[0])


def test_refresh_writes_set_only_when_enabled(db, monkeypatch):
    _daily(db, "monitoring", "vmagent", "TooManyLogs", 7)
    r = _SyncRedis()
    assert cl.refresh_chronic_set(db, r, now=NOW)["status"] == "skipped"
    assert cl.REDIS_SET_KEY not in r.sets
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_ENABLED", True)
    assert cl.refresh_chronic_set(db, r, now=NOW) == {"status": "ok", "keys": 1}
    assert r.sets[cl.REDIS_SET_KEY] == {"TooManyLogs|vmagent"}


class _AsyncRedis:
    def __init__(self, members=()):
        self.members = set(members)
        self.store: dict = {}

    async def sismember(self, key, m):
        return m in self.members

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.store:
            return None
        self.store[key] = str(value)
        return True

    async def incr(self, key):
        self.store[key] = str(int(self.store.get(key, 0)) + 1)
        return int(self.store[key])

    async def delete(self, key):
        self.store.pop(key, None)


def _decide(monkeypatch, client, severity="warning"):
    monkeypatch.setattr("app.services.alert_dedup._get_client", lambda: client)
    return asyncio.run(decide_send(
        alertname="TooManyLogs", namespace="monitoring", service="vmagent",
        severity=severity, db=None,
    ))


def test_decide_send_suppresses_chronic_longterm(monkeypatch):
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_ENABLED", True)
    client = _AsyncRedis({"TooManyLogs|vmagent"})
    assert _decide(monkeypatch, client) == Decision.SUPPRESS_CHRONIC_LONGTERM
    # L2-счётчик не тронут: карточки не было
    assert not client.store


def test_decide_send_critical_and_flag_off_pass(monkeypatch):
    client = _AsyncRedis({"TooManyLogs|vmagent"})
    assert _decide(monkeypatch, client) == Decision.SEND
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_ENABLED", True)
    assert _decide(monkeypatch, _AsyncRedis({"TooManyLogs|vmagent"}), severity="critical") == Decision.SEND


def test_decide_send_respects_namespace_scope(monkeypatch):
    # Набор ключуется без namespace: хроника из разрешённого ns не должна
    # глушить тот же alertname|сервис в ns вне раскатки.
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_ENABLED", True)
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_NAMESPACES", ["prod-*"])
    client = _AsyncRedis({"TooManyLogs|vmagent"})
    assert _decide(monkeypatch, client) == Decision.SEND  # ns=monitoring
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_NAMESPACES", ["monitoring"])
    assert _decide(monkeypatch, _AsyncRedis({"TooManyLogs|vmagent"})) == Decision.SUPPRESS_CHRONIC_LONGTERM


def test_decide_send_check_longterm_false_skips_l6(monkeypatch):
    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_ENABLED", True)
    client = _AsyncRedis({"TooManyLogs|vmagent"})
    monkeypatch.setattr("app.services.alert_dedup._get_client", lambda: client)
    decision = asyncio.run(decide_send(
        alertname="TooManyLogs", namespace="monitoring", service="vmagent",
        severity="warning", db=None, check_longterm=False,
    ))
    assert decision == Decision.SEND


def test_group_all_chronic_longterm(monkeypatch):
    from app.services.alert_dedup import group_all_chronic_longterm

    monkeypatch.setattr(settings, "CHRONIC_LONGTERM_NAMESPACES", ["prod-*", "monitoring"])
    client = _AsyncRedis({"TooManyLogs|vmagent", "TooManyLogs|seq"})
    monkeypatch.setattr("app.services.alert_dedup._get_client", lambda: client)

    def run(members):
        return asyncio.run(group_all_chronic_longterm("TooManyLogs", members))

    assert run([("monitoring", "vmagent"), ("prod-k1", "seq")]) is True
    # Один нехронический сервис — группу не глушим.
    assert run([("monitoring", "vmagent"), ("prod-k1", "api")]) is False
    # ns вне раскатки или сервис не определён — тоже нет.
    assert run([("monitoring", "vmagent"), ("dev-1", "seq")]) is False
    assert run([("monitoring", "vmagent"), ("prod-k1", None)]) is False


def test_multi_alert_incident_does_not_make_signal_chronic(db):
    service = upsert_service(db, namespace="prod-island5", name="town-worker")
    db.flush()
    db.add(KGIncident(
        incident_key="k-multi", namespace="prod-island5", service_name="town-worker",
        service_id=service.id, status="open", severity="warning",
        opened_at=NOW - timedelta(days=10), last_alert_at=NOW,
        alert_count=2, alertnames=["CPUThrottlingHigh", "KubePodCrashLooping"],
        fingerprints=["a", "b"], reopened_count=0, noise=False,
    ))
    db.flush()
    assert cl.compute_chronic(db, now=NOW) == []


def test_continuous_open_alert_row_is_chronic(db):
    from app.knowledge_graph.schema import AlertEvent
    service = upsert_service(db, namespace="monitoring", name="seq")
    db.flush()
    db.add(AlertEvent(service_id=service.id, alertname="SeqStorageNearLimit", severity="warning",
                      fingerprint="fp-seq", fired_at=NOW - timedelta(days=12),
                      last_notified_at=NOW - timedelta(hours=1)))
    db.flush()
    out = cl.compute_chronic(db, now=NOW)
    assert [(e.alertname, e.service) for e in out] == [("SeqStorageNearLimit", "seq")]
