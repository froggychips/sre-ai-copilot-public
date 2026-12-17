"""Продуктовые метрики: полнота карточки, повторы, отклик, воронка, отчёт."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from prometheus_client import CollectorRegistry

from app.services import product_metrics as pm


class FakeRedis:
    def __init__(self):
        self.kv, self.h = {}, {}

    def set(self, k, v, nx=False, ex=None):
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        return True

    def get(self, k):
        return self.kv.get(k)

    def hincrby(self, k, f, v):
        self.h.setdefault(k, {})
        self.h[k][f] = int(self.h[k].get(f, 0)) + v

    def hgetall(self, k):
        return {f: str(v) for f, v in self.h.get(k, {}).items()}

    def expire(self, k, ttl):
        return True


def _sample(metric, **labels):
    for m in metric.collect():
        for s in m.samples:
            if s.name.endswith("_total") and all(s.labels.get(k) == v for k, v in labels.items()):
                return s.value
    return 0.0


# ── card_quality ────────────────────────────────────────────────────────────

def test_full_enriched_card_is_complete():
    embed = {
        "title": "🚨 PROD · KubePodCrashLooping · town-service",
        "fields": [
            {"name": "Нода", "value": "`prod-k1`"},
            {"name": "🎯 Скорее всего", "value": "OOMKilled после деплоя"},
            {"name": "📖 Runbook", "value": "[KubePodCrashLooping](https://x/runbook)"},
        ],
    }
    q = pm.card_quality(embed, "town-service")
    assert q == {"service": "yes", "node": "name", "runbook": "yes", "rca": "yes",
                 "noise": "no", "complete": "yes"}


def test_unknown_service_ip_node_no_rca():
    embed = {
        "title": "🔇 HostHighCpuLoad · ? · 🔇 META-AGGREGATE",
        "fields": [{"name": "Нода", "value": "10.1.2.3:9100"}],
    }
    q = pm.card_quality(embed, "?")
    assert q["service"] == "no" and q["node"] == "ip" and q["rca"] == "no"
    assert q["noise"] == "yes" and q["complete"] == "no" and q["runbook"] == "no"


def test_llm_report_placeholder_root_cause_is_not_rca():
    embed = {"fields": [{"name": "Root Cause",
                         "value": "Manual triage required — no hypothesis survived"}]}
    assert pm.card_quality(embed, "svc")["rca"] == "no"
    embed["fields"][0]["value"] = "Диск заполнен WAL-ами"
    assert pm.card_quality(embed, "svc")["rca"] == "yes"


def test_compact_card_without_fields():
    q = pm.card_quality({"title": "⚠️ X · svc"}, "svc")
    assert q["node"] == "none" and q["rca"] == "no" and q["service"] == "yes"


# ── счётчики ────────────────────────────────────────────────────────────────

def test_record_post_counts_quality_and_repeat():
    path = "test_path_repeat"
    embed = {"title": "t", "fields": []}
    pm.record_card_post(path, embed, "svc", key="k1", now=1000.0)
    pm.record_card_post(path, embed, "svc", key="k1", now=1000.0 + 1800)  # повтор
    pm.record_card_post(path, embed, "svc", key="k1", now=1000.0 + 1800 + 7200)  # уже не повтор
    pm.record_card_post(path, embed, None, key="k2", now=1000.0 + 1801)
    pm.record_card_patch(path)
    assert _sample(pm.DISCORD_CARDS, path=path, action="post") == 4
    assert _sample(pm.DISCORD_CARDS, path=path, action="patch") == 1
    assert _sample(pm.DISCORD_CARD_REPEATS, path=path) == 1
    assert _sample(pm.DISCORD_CARD_QUALITY, path=path, field="service", state="no") == 1
    assert _sample(pm.DISCORD_CARD_QUALITY, path=path, field="service", state="yes") == 3


def test_record_post_never_raises():
    pm.record_card_post("test_path_bad", "not-a-dict", object())  # type: ignore[arg-type]


# ── воронка ремедиаций ─────────────────────────────────────────────────────

def test_remediation_funnel():
    agg = {
        "decisions": {"block": 10, "approve": 3, "auto": 1},
        "approvals": {"approved": 2, "declined": 1},
        "attempts": {"applied": 1, "verified": 1, "verification_failed": 1, "failed": 1},
    }
    f = pm.remediation_funnel(agg)
    assert f == {"decisions": 14, "blocked": 10, "proposed": 4, "approved": 2,
                 "declined": 1, "executed": 3, "verified": 1, "failed": 2}
    assert pm.remediation_funnel({"decisions": {}}) is None


def test_db_aggregates_on_sqlite():
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session

    eng = create_engine("sqlite://")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE kg_incidents (opened_at TIMESTAMP, noise BOOLEAN, severity TEXT)"))
        c.execute(text("CREATE TABLE kg_remediation_decisions (created_at TIMESTAMP, decision TEXT)"))
        c.execute(text("CREATE TABLE kg_action_approvals (created_at TIMESTAMP, status TEXT)"))
        # attempts нет — ключ должен пропасть, а не стать нулём
        now = datetime(2026, 12, 17, 12, 0)
        for d, noise, sev in ((1, 1, "warning"), (2, 0, "info"), (10, 0, "critical")):
            c.execute(text("INSERT INTO kg_incidents VALUES (:t, :n, :s)"),
                      {"t": now - timedelta(days=d), "n": noise, "s": sev})
        c.execute(text("INSERT INTO kg_remediation_decisions VALUES (:t, 'block')"),
                  {"t": now - timedelta(days=1)})
    with Session(eng) as db:
        agg = pm.db_aggregates(db, datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc),
                               datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc))
    assert agg["incidents"] == {"total": 2, "noise": 1, "routable": 1}
    assert agg["decisions"] == {"block": 1}
    assert agg["approvals"] == {}
    assert "attempts" not in agg
    assert pm.remediation_funnel(agg) is None


# ── отклик ─────────────────────────────────────────────────────────────────

class FakeResp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


class FakeHttp:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append(url)
        if "webhooks" in url:
            return FakeResp({"id": "wh1", "channel_id": "ch1"})
        return FakeResp(self.pages.pop(0) if self.pages else [])


def _msg(mid, age_min, now, **kw):
    m = {"id": mid, "timestamp": (now - timedelta(minutes=age_min)).isoformat(),
         "webhook_id": "wh1", "embeds": [{"title": "🚨 X"}]}
    m.update(kw)
    return m


def test_scan_counts_cards_aged_1_to_3h_once(monkeypatch):
    monkeypatch.setattr(pm.settings, "DISCORD_BOT_TOKEN", "t", raising=False)
    monkeypatch.setattr(pm.settings, "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/1/x")
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    page = [
        _msg("1", 30, now),  # слишком свежая
        _msg("2", 70, now, reactions=[{"count": 1, "me": False}]),
        _msg("3", 80, now, thread={"id": "t"}),
        _msg("4", 90, now, reactions=[{"count": 1, "me": True}]),  # реакция самого бота
        _msg("5", 95, now, embeds=[{"title": "✅ resolved: X"}]),  # resolved — не карточка
        _msg("6", 100, now, webhook_id="other"),  # чужой вебхук
        _msg("7", 200, now),  # старше окна — конец
    ]
    r = FakeRedis()
    totals = pm.scan_card_responses(r, FakeHttp([page]), now=now)
    assert totals == {"checked": 3, "reacted": 1, "threaded": 1, "responded": 2}
    # повторный прогон не удваивает
    totals2 = pm.scan_card_responses(r, FakeHttp([page]), now=now)
    assert totals2["checked"] == 0
    win = pm.response_window(r, now + timedelta(days=1))
    assert win == {"checked": 3, "reacted": 1, "threaded": 1, "responded": 2}


def test_scan_skips_without_bot(monkeypatch):
    monkeypatch.setattr(pm.settings, "DISCORD_BOT_TOKEN", None, raising=False)
    assert pm.scan_card_responses(FakeRedis(), FakeHttp([])) == {"status_skipped": 1}


def test_response_window_none_when_empty():
    assert pm.response_window(FakeRedis(), datetime.now(timezone.utc)) is None


# ── collector ──────────────────────────────────────────────────────────────

def test_collector_exports_from_redis(monkeypatch):
    r = FakeRedis()
    r.set(pm.DB7D_KEY, json.dumps({
        "incidents": {"total": 10, "noise": 4},
        "decisions": {"block": 2}, "approvals": {}, "attempts": {},
    }))
    import app.metrics
    monkeypatch.setattr(app.metrics, "_redis", lambda: r)
    reg = CollectorRegistry()
    reg.register(pm.ProductMetricsCollector())
    assert reg.get_sample_value("copilot_product_incidents_7d", {"kind": "noise"}) == 4
    assert reg.get_sample_value("copilot_product_remediation_7d", {"stage": "blocked"}) == 2
    assert reg.get_sample_value("copilot_product_card_responses_7d", {"kind": "checked"}) is None


def test_register_collector_respects_flag(monkeypatch):
    monkeypatch.setattr(pm, "_collector_registered", False)
    monkeypatch.setattr(pm.settings, "PRODUCT_METRICS_ENABLED", False, raising=False)
    assert pm.register_collector(CollectorRegistry()) is False


# ── недельный отчёт ────────────────────────────────────────────────────────

def test_weekly_report_renders_all_sections(monkeypatch):
    now = datetime(2026, 12, 21, 6, 30, tzinfo=timezone.utc)

    def fake_agg(db, start, end):
        cur = end == now
        return {
            "incidents": {"total": 100 if cur else 200, "noise": 20 if cur else 100,
                          "routable": 100 if cur else 200},
            "decisions": {"block": 5}, "approvals": {}, "attempts": {},
        }

    monkeypatch.setattr(pm, "db_aggregates", fake_agg)

    class VM:
        async def query_instant(self, q):
            prev = "offset 7d" in q
            if 'action="post"' in q:
                return 300.0 if prev else 150.0
            if 'field="service",state="yes"' in q:
                return 150.0 if prev else 120.0
            return 0.0

    r = FakeRedis()
    day = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    r.h[pm.resp_day_key(day)] = {"checked": 10, "responded": 2, "reacted": 2, "threaded": 0}
    text = asyncio.run(pm.build_weekly_report(None, VM(), r, now=now))
    assert "Продуктовые метрики" in text
    assert "карточек на инцидент: 1.50 (+0.00)" in text
    assert "сервис определён: 80% (+30 п.п.)" in text
    assert "с откликом: 20%" in text
    assert "0 (+0) → 0 (+0) → 0 (+0) → 0 (+0)" in text
    assert "заблокировано policy 5 (+0) из 5 (+0)" in text


def test_weekly_report_without_vm_and_redis(monkeypatch):
    monkeypatch.setattr(pm, "db_aggregates", lambda db, s, e: {})
    text = asyncio.run(pm.build_weekly_report(None, None, None))
    assert text.count("нет данных") >= 5


def test_send_weekly_report_disabled(monkeypatch):
    monkeypatch.setattr(pm.settings, "PRODUCT_METRICS_WEEKLY_REPORT_ENABLED", False, raising=False)
    assert asyncio.run(pm.send_weekly_report(None)) == {"status": "skipped", "reason": "disabled"}


def test_beat_entries_registered():
    from app.workers.tasks import celery_app

    tasks = {v["task"] for v in celery_app.conf.beat_schedule.values()}
    assert {"product_metrics_hourly", "product_metrics_weekly_report"} <= tasks
    assert "product_metrics_hourly" in celery_app.tasks
    assert "product_metrics_weekly_report" in celery_app.tasks


def test_hourly_task_skips_when_disabled(monkeypatch):
    from app.workers import tasks

    monkeypatch.setattr(tasks.settings, "PRODUCT_METRICS_ENABLED", False, raising=False)
    assert tasks.product_metrics_hourly_task.run() == {"status": "skipped", "reason": "disabled"}


def test_enriched_post_and_patch_are_counted(monkeypatch):
    """_post_or_patch_enriched: новый POST → post, повтор в окне → patch."""
    from app.services.discord import service as svc_mod

    store = {}

    def claim(key, **kw):
        if key in store:
            return store[key]
        store[key] = {}
        return None

    def save(key, msg_id, **kw):
        store[key] = {"msg_id": msg_id}

    monkeypatch.setattr(svc_mod.dedup_store, "claim", claim)
    monkeypatch.setattr(svc_mod.dedup_store, "save", save)
    monkeypatch.setattr(svc_mod.dedup_store, "release", lambda key: store.pop(key, None))

    class R:
        status_code = 200

        def json(self):
            return {"id": "m1"}

    service = svc_mod.DiscordService()

    async def fake_req(client, method, url, json=None):
        return R()

    async def fake_patch(**kw):
        return None

    monkeypatch.setattr(service, "_request_with_ratelimit", fake_req)
    monkeypatch.setattr(service, "_patch_enriched_recurrence", fake_patch)
    before_post = _sample(pm.DISCORD_CARDS, path="enriched", action="post")
    before_patch = _sample(pm.DISCORD_CARDS, path="enriched", action="patch")
    embed = {"title": "🚨 X · svc", "fields": []}
    kw = dict(url="https://discord.com/api/webhooks/1/x", payload={"embeds": [embed]},
              embed=embed, alertname="X", namespace="ns", service="svc", severity="critical")
    assert asyncio.run(service._post_or_patch_enriched(**kw)) is True
    assert asyncio.run(service._post_or_patch_enriched(**kw)) is True
    assert _sample(pm.DISCORD_CARDS, path="enriched", action="post") == before_post + 1
    assert _sample(pm.DISCORD_CARDS, path="enriched", action="patch") == before_patch + 1
