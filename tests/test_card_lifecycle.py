"""Жизненный цикл карточки: скользящее окно, правка при resolve, шторм.

PG на локальном прогоне нет — строки discord_dedup живут в SQLite in-memory
(та же ORM-модель), Discord подменён записью вызовов, Redis — словарём.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.services.discord import card_lifecycle as cl
from app.services.discord import dedup_store
from app.services.discord.dedup import _compute_enriched_key

# ── фикстуры ────────────────────────────────────────────────────────────────


@pytest.fixture
def sqlite_store(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    dedup_store.DiscordDedupEntry.__table__.create(engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(dedup_store, "_pg_session", Session)
    yield Session
    engine.dispose()


class _Resp:
    def __init__(self, status: int, body: Dict[str, Any] | None = None):
        self.status_code = status
        self._body = body or {}
        self.text = str(self._body)
        self.headers: Dict[str, str] = {}

    def json(self):
        return self._body


@pytest.fixture
def discord(monkeypatch):
    """Подмена HTTP к Discord: пишем вызовы, отвечаем по сценарию."""
    calls: List[tuple] = []
    state = {"next_id": 100, "patch_status": 200}

    def fake_send(method, url, payload):
        calls.append((method, url, payload))
        if method == "post":
            state["next_id"] += 1
            return _Resp(200, {"id": str(state["next_id"])})
        return _Resp(state["patch_status"])

    monkeypatch.setattr(cl, "_send_sync", fake_send)
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/tok")
    monkeypatch.setattr(settings, "DISCORD_DRY_RUN", False)
    return SimpleNamespace(calls=calls, state=state)


class _FakePipe:
    def __init__(self, r):
        self.r, self.ops = r, []

    def zadd(self, k, mapping):
        self.ops.append(("zadd", k, mapping))

    def zremrangebyscore(self, k, lo, hi):
        self.ops.append(("zrem", k, hi))

    def zcard(self, k):
        self.ops.append(("zcard", k))

    def expire(self, k, ttl):
        self.ops.append(("noop",))

    def exists(self, k):
        self.ops.append(("exists", k))

    async def execute(self):
        out = []
        for op in self.ops:
            if op[0] == "zadd":
                self.r.z.setdefault(op[1], {}).update(op[2])
                out.append(len(op[2]))
            elif op[0] == "zrem":
                z = self.r.z.get(op[1], {})
                for m in [m for m, s in z.items() if s <= op[2]]:
                    del z[m]
                out.append(0)
            elif op[0] == "zcard":
                out.append(len(self.r.z.get(op[1], {})))
            elif op[0] == "exists":
                out.append(1 if op[1] in self.r.kv else 0)
            else:
                out.append(True)
        return out


class _FakeRedis:
    def __init__(self):
        self.z: Dict[str, Dict[str, float]] = {}
        self.kv: Dict[str, str] = {}

    def pipeline(self, transaction=True):
        return _FakePipe(self)

    async def set(self, k, v, nx=False, ex=None):
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True

    async def expire(self, k, ttl):
        return True

    async def exists(self, k):
        return 1 if k in self.kv else 0


@pytest.fixture
def storm_on(monkeypatch):
    r = _FakeRedis()
    monkeypatch.setattr(cl, "_client", r)
    monkeypatch.setattr(settings, "DISCORD_STORM_ENABLED", True)
    monkeypatch.setattr(settings, "DISCORD_STORM_FAMILIES", "Nats")
    monkeypatch.setattr(settings, "DISCORD_STORM_THRESHOLD", 5)
    monkeypatch.setattr(settings, "DISCORD_STORM_WINDOW_SECONDS", 900)
    return r


def _inc(alertname, ns, sev="critical", **labels):
    lb = {"alertname": alertname, "namespace": ns, **labels}
    return SimpleNamespace(labels=lb, namespace=ns, severity=sev)


# ── скользящее окно ─────────────────────────────────────────────────────────


def test_is_fresh_default_anchors_first_ts(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_CARD_SLIDING_WINDOW", False)
    # Повтор через 40 мин после первого поста, 5 мин после прошлого — окно 30 мин
    # истекло: прежнее поведение (новая карточка).
    assert not dedup_store.is_fresh(0.0, 2100.0, 1800, 2400.0)


def test_is_fresh_sliding_follows_last_ts(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_CARD_SLIDING_WINDOW", True)
    monkeypatch.setattr(settings, "DISCORD_CARD_MAX_AGE_SECONDS", 6 * 3600)
    assert dedup_store.is_fresh(0.0, 2100.0, 1800, 2400.0)
    # Тишина дольше окна — карточка закрыта.
    assert not dedup_store.is_fresh(0.0, 2100.0, 1800, 2100.0 + 1801)
    # Потолок жизни карточки.
    assert not dedup_store.is_fresh(0.0, 6 * 3600.0, 1800, 6 * 3600.0 + 10)


def test_sliding_window_in_memory_claim_patches_flapping_alert(monkeypatch):
    """Флап каждые 20 мин час подряд: одна карточка (claim отдаёт запись)."""
    def _boom():
        raise RuntimeError("pg down")
    monkeypatch.setattr(dedup_store, "_pg_session", _boom)
    monkeypatch.setattr(dedup_store, "_pg_warned", True)
    monkeypatch.setattr(settings, "DISCORD_CARD_SLIDING_WINDOW", True)
    from app.services.discord import dedup as st
    st._recent_enriched.clear()
    assert dedup_store.claim("k", ttl_sec=1800, now=0.0) is None
    dedup_store.save("k", msg_id="m1", embed=None, now=0.0)
    for t in (1200.0, 2400.0, 3600.0):
        rec = dedup_store.claim("k", ttl_sec=1800, now=t)
        assert rec is not None and rec["msg_id"] == "m1"
        dedup_store.bump("k", now=t)
    st._recent_enriched.clear()


def test_purge_keeps_storm_row_until_quiet(sqlite_store, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_CARD_SLIDING_WINDOW", False)
    monkeypatch.setattr(settings, "DISCORD_RESOLVED_EDITS_CARD", False)
    monkeypatch.setattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800)
    from app.services.discord.dedup_store import DiscordDedupEntry, _to_dt
    with sqlite_store() as db:
        db.add(DiscordDedupEntry(key="card", msg_id="1", first_ts=_to_dt(0), last_ts=_to_dt(0)))
        db.add(DiscordDedupEntry(key="storm", msg_id="2", first_ts=_to_dt(0),
                                 last_ts=_to_dt(3000), severity="storm"))
        db.commit()
    assert dedup_store.purge_stale(1800, now=3600.0) == 1
    with sqlite_store() as db:
        assert db.get(DiscordDedupEntry, "storm") is not None
        assert db.get(DiscordDedupEntry, "card") is None
    # Стихший шторм purge не трогает, пока идёт окно финализации карточки.
    assert dedup_store.purge_stale(1800, now=3000.0 + 1801) == 0
    grace = dedup_store.STORM_FINALIZE_GRACE_SECONDS
    assert dedup_store.purge_stale(1800, now=3000.0 + 1801 + grace) == 1


# ── шторм: детекция (API-сторона) ───────────────────────────────────────────


def test_storm_family_longest_prefix(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_STORM_FAMILIES", "Nats, NatsJetStream")
    assert cl.storm_family("NatsJetStreamStreamsLost") == "NatsJetStream"
    assert cl.storm_family("NatsClientConnectionsDropped") == "Nats"
    assert cl.storm_family("KubePodCrashLooping") is None


def test_env_scope_groups_prod():
    assert cl.env_scope("prod-island3") == "prod"
    assert cl.env_scope("prod-shared") == "prod"
    assert cl.env_scope("squad-12") == "squad"
    assert cl.env_scope("monitoring") == "monitoring"
    assert cl.env_scope(None) == "cluster"


def test_storm_absorb_off_by_default(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_STORM_ENABLED", False)
    incs = [_inc("NatsClientConnectionsDropped", f"prod-island{i}") for i in range(9)]
    assert asyncio.run(cl.storm_absorb("NatsClientConnectionsDropped", incs)) is None


def test_storm_absorb_reconstructs_30_11(storm_on):
    """30.11 12:23 — первая группа (1 королевство) постится как обычно,
    12:28 — пачка ещё на 8 королевств переходит порог и уходит в шторм;
    дальше всё семейство в prod идёт в штормовую карточку."""
    first = [_inc("NatsClientConnectionsDropped", "prod-island1")]
    assert asyncio.run(cl.storm_absorb("NatsClientConnectionsDropped", first)) is None
    wave = [_inc("NatsClientConnectionsDropped", f"prod-island{i}") for i in range(2, 10)]
    assert asyncio.run(cl.storm_absorb("NatsClientConnectionsDropped", wave)) == ("Nats", "prod")
    later = [_inc("NatsJetStreamStreamsLost", "prod-island4")]
    assert asyncio.run(cl.storm_absorb("NatsJetStreamStreamsLost", later)) == ("Nats", "prod")
    # Другая env-группа — свой счёт.
    other = [_inc("NatsJetStreamStreamsLost", "preprod-island1")]
    assert asyncio.run(cl.storm_absorb("NatsJetStreamStreamsLost", other)) is None
    # Не-семейство не трогаем.
    assert asyncio.run(cl.storm_absorb("KubePodCrashLooping", [_inc("KubePodCrashLooping", "prod-island1")])) is None
    # ProdAlertSurge при активном шторме prod — в штормовую карточку.
    surge = [_inc("ProdAlertSurge", "prod-shared", sev="warning")]
    assert asyncio.run(cl.storm_absorb("ProdAlertSurge", surge)) == ("Nats", "prod")


def test_repeats_of_same_target_do_not_make_a_storm(storm_on):
    """Порог — по РАЗЛИЧНЫМ целям: один флапающий поток шторма не делает."""
    for _ in range(10):
        incs = [_inc("NatsJetStreamStreamsLost", "prod-island2")]
        assert asyncio.run(cl.storm_absorb("NatsJetStreamStreamsLost", incs)) is None


def test_storm_absorb_redis_down_fails_open(monkeypatch):
    class Broken:
        def pipeline(self, transaction=True):
            raise ConnectionError("redis down")
    monkeypatch.setattr(cl, "_client", Broken())
    monkeypatch.setattr(settings, "DISCORD_STORM_ENABLED", True)
    monkeypatch.setattr(settings, "DISCORD_STORM_FAMILIES", "Nats")
    incs = [_inc("NatsClientConnectionsDropped", f"prod-island{i}") for i in range(9)]
    assert asyncio.run(cl.storm_absorb("NatsClientConnectionsDropped", incs)) is None


# ── шторм: карточка (воркер) ────────────────────────────────────────────────


def test_merge_and_render_storm_meta():
    items = [
        cl.storm_item(_inc("NatsJetStreamConsumerStuck", "prod-island1",
                           sev="warning", stream_name="town", consumer_name="c1"), now=100.0),
        cl.storm_item(_inc("NatsClientConnectionsDropped", "prod-island2"), now=160.0),
        cl.storm_item(_inc("NatsClientConnectionsDropped", "prod-island2"), now=220.0),
    ]
    meta = cl.merge_storm_meta(None, "Nats", "prod", items)
    assert meta["by_alertname"] == {"NatsJetStreamConsumerStuck": 1, "NatsClientConnectionsDropped": 2}
    assert len(meta["targets"]) == 2
    assert meta["first_ts"] == 100.0 and meta["last_ts"] == 220.0
    meta = cl.merge_storm_meta(meta, "Nats", "prod", [
        cl.storm_item(_inc("NatsClientConnectionsDropped", "prod-island2"), resolved=True, now=300.0),
    ])
    embed = cl.render_storm_embed(meta)
    assert "шторм Nats*" in embed["title"] and "2 целей, горят 1" in embed["title"]
    body = " ".join(f["value"] for f in embed["fields"])
    assert "prod-island1 · town" in body and "✅ prod-island2" in body


def test_storm_card_posts_once_then_patches(sqlite_store, discord):
    w1 = [cl.storm_item(_inc("NatsClientConnectionsDropped", f"prod-island{i}")) for i in range(2, 10)]
    assert cl.apply_storm_update("Nats", "prod", w1)["outcome"] == "posted"
    w2 = [cl.storm_item(_inc("NatsJetStreamStreamsLost", "prod-island4"))]
    assert cl.apply_storm_update("Nats", "prod", w2)["outcome"] == "patched"
    methods = [c[0] for c in discord.calls]
    assert methods == ["post", "patch"]
    # Без mention: штормовая карточка никого не пингует.
    assert discord.calls[0][2]["allowed_mentions"] == {"parse": []}
    assert discord.calls[1][1].endswith("/messages/101")
    with sqlite_store() as db:
        row = db.get(dedup_store.DiscordDedupEntry, cl.storm_card_key("Nats", "prod"))
        assert row.severity == "storm" and row.count == 9
        assert len(row.meta["targets"]) == 9


def test_storm_card_reposts_when_message_deleted(sqlite_store, discord):
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island1"))])
    discord.state["patch_status"] = 404
    out = cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island2"))])
    assert out["outcome"] == "posted"
    assert [c[0] for c in discord.calls] == ["post", "patch", "post"]


def test_storm_after_quiet_starts_new_card(sqlite_store, discord, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800)
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island1"), now=10.0)], now=10.0)
    out = cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island2"), now=5000.0)], now=5000.0)
    assert out == {"outcome": "posted", "targets": 1}


def test_storm_patch_failure_retries_without_commit(sqlite_store, discord):
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island1"))])
    discord.state["patch_status"] = 503
    with pytest.raises(RuntimeError):
        cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island2"))])
    with sqlite_store() as db:
        row = db.get(dedup_store.DiscordDedupEntry, cl.storm_card_key("Nats", "prod"))
        # Метаданные не зафиксированы: повтор задачи дольёт prod-island2.
        assert row.count == 1 and len(row.meta["targets"]) == 1
    discord.state["patch_status"] = 200
    out = cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island2"))])
    assert out == {"outcome": "patched", "targets": 2}


def test_finalize_quiet_storm_patches_ended_and_deletes(sqlite_store, discord, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800)
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island1"), now=10.0)], now=10.0)
    # Ещё в quiet-окне — не трогаем.
    assert cl.finalize_quiet_storms(now=100.0) == {"finalized": 0, "failed": 0}
    discord.state["patch_status"] = 503
    assert cl.finalize_quiet_storms(now=2000.0) == {"finalized": 0, "failed": 1}
    key = cl.storm_card_key("Nats", "prod")
    with sqlite_store() as db:
        assert db.get(dedup_store.DiscordDedupEntry, key) is not None
    discord.state["patch_status"] = 200
    assert cl.finalize_quiet_storms(now=2100.0) == {"finalized": 1, "failed": 0}
    method, url, payload = discord.calls[-1]
    assert method == "patch" and url.endswith("/messages/101")
    assert payload["embeds"][0]["description"].startswith("Шторм стих")
    with sqlite_store() as db:
        assert db.get(dedup_store.DiscordDedupEntry, key) is None


def test_storm_after_quiet_finalizes_old_card(sqlite_store, discord, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_STORM_QUIET_SECONDS", 1800)
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island1"), now=10.0)], now=10.0)
    cl.apply_storm_update("Nats", "prod", [cl.storm_item(_inc("NatsX", "prod-island2"), now=5000.0)], now=5000.0)
    assert [c[0] for c in discord.calls] == ["post", "patch", "post"]
    assert discord.calls[1][2]["embeds"][0]["description"].startswith("Шторм стих")


# ── resolve правит карточку ─────────────────────────────────────────────────


def _seed_card(Session, key, msg_id="555", title="🚨 PROD · KubePodCrashLooping — svc"):
    from app.services.discord.dedup_store import DiscordDedupEntry, _to_dt
    import time
    now = time.time()
    with Session() as db:
        db.add(DiscordDedupEntry(key=key, msg_id=msg_id, embed={
            "title": title, "color": 1, "footer": {"text": "base · ×3 в 30мин"},
        }, first_ts=_to_dt(now - 3600), last_ts=_to_dt(now - 3000), count=3))
        db.commit()


def test_resolve_edits_original_card(sqlite_store, discord):
    key = _compute_enriched_key("KubePodCrashLooping", "prod-island1", "svc", "warning")
    _seed_card(sqlite_store, key)
    out = cl.apply_resolve_edit(alertname="KubePodCrashLooping", namespace="prod-island1",
                                service="svc", severity="warning", duration_min=75)
    assert out == "edited"
    method, url, payload = discord.calls[0]
    assert method == "patch" and url.endswith("/messages/555")
    emb = payload["embeds"][0]
    assert emb["title"].startswith("✅ PROD")
    assert "✅ resolved" in emb["footer"]["text"] and "длился 1ч 15м" in emb["footer"]["text"]
    assert emb["footer"]["text"].startswith("base · ×3")


def test_resolve_falls_back_to_notice_on_404_for_critical(sqlite_store, discord, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_RESOLVED_NOTICE_MIN_MINUTES", 30)
    key = _compute_enriched_key("PostgresDown", "prod-island1", "db", "critical")
    _seed_card(sqlite_store, key)
    discord.state["patch_status"] = 404
    out = cl.apply_resolve_edit(alertname="PostgresDown", namespace="prod-island1",
                                service="db", severity="critical", duration_min=40)
    assert out == "notice"
    assert [c[0] for c in discord.calls] == ["patch", "post"]


def test_resolve_without_card_warning_is_silent(sqlite_store, discord):
    out = cl.apply_resolve_edit(alertname="X", namespace="prod-island1",
                                service="svc", severity="warning", duration_min=90)
    assert out == "skipped" and discord.calls == []


def test_resolve_without_card_short_critical_skipped(sqlite_store, discord, monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_RESOLVED_NOTICE_MIN_MINUTES", 30)
    out = cl.apply_resolve_edit(alertname="X", namespace="prod-island1",
                                service="svc", severity="critical", duration_min=5)
    assert out == "skipped" and discord.calls == []


# ── PATCH повтора → 404 → новое сообщение (async-путь enriched) ──────────────


def test_enriched_recurrence_404_reposts_and_keeps_count(monkeypatch):
    from app.services.discord import dedup as st
    from app.services.discord import service as svc

    def _boom():
        raise RuntimeError("pg down")
    monkeypatch.setattr(dedup_store, "_pg_session", _boom)
    monkeypatch.setattr(dedup_store, "_pg_warned", True)
    st._recent_enriched.clear()
    dedup_store.save("k", msg_id="old", embed={"title": "t"}, now=1000.0)

    calls = []

    async def fake_req(self, client, method, url, *, json, **kw):
        calls.append((method, url))
        if method == "patch":
            return _Resp(404)
        return _Resp(200, {"id": "new"})

    monkeypatch.setattr(svc.DiscordService, "_request_with_ratelimit", fake_req)
    asyncio.run(svc.DiscordService()._patch_enriched_recurrence(
        url="https://discord.com/api/webhooks/1/tok", embed={"title": "t", "footer": {"text": "f"}},
        key="k", ttl_sec=1800, now=1100.0,
    ))
    assert [c[0] for c in calls] == ["patch", "post"]
    assert "wait=true" in calls[1][1]
    rec = st._recent_enriched["k"]
    assert rec["msg_id"] == "new" and rec["count"] == 2
    st._recent_enriched.clear()
