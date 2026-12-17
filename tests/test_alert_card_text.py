"""Карточка без разбора: «система» вместо «?», русская суть, IP:порт → нода.

Метки — по форме живых алертов (ALERTS в VictoriaMetrics, 17.12.2026),
адреса и имена выдуманные.
"""
from unittest.mock import MagicMock, patch

import pytest

from app.models.incident import Incident
from app.services import alert_card_text as act
from app.services.alert_enrichment import EnrichedContext
from app.services.discord_service import DiscordService

NODE_EXP = {"alertname": "NodeFilesystemAlmostOutOfSpace", "job": "node-exporter",
            "service": "vm-node-exporter", "pod": "vm-node-exporter-7hnfd",
            "container": "node-exporter", "namespace": "monitoring",
            "instance": "10.20.30.40:9100", "node": "dev-77"}


# ── system_label ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("labels,expected", [
    ({"alertname": "SeqStorageNearLimit", "namespace": "prod-island3"}, "Seq · prod-island3"),  # pii-allow: система · ns
    ({"alertname": "NatsJetStreamStreamsLost", "namespace": "prod-shared"}, "NATS · prod-shared"),  # pii-allow: система · ns
    ({"alertname": "ClickHouseProdReplicaLag"}, "ClickHouse"),
    ({"alertname": "TooHighSlowInsertsRate", "instance": "10.1.2.3:8428"}, "VictoriaMetrics"),
    ({"alertname": "GoldpingerMissing"}, "сеть подов (Goldpinger)"),
    ({"alertname": "ProdRestartsSpike", "namespace": "prod-island1"}, "namespace prod-island1"),
    ({"alertname": "SomethingOnNode", "node": "dev-5"}, "нода dev-5"),
    ({"alertname": "ProdEndpointDown", "instance": "https://api.example.test/town/health/ready"},
     "проба api.example.test/town/health/ready"),
    ({"alertname": "Mystery"}, None),
])
def test_system_label(labels, expected):
    assert act.system_label(labels) == expected


# ── gist_ru ─────────────────────────────────────────────────────────────────

def test_gist_known_template_is_russian_and_names_object():
    g = act.gist_ru({"alertname": "CPUThrottlingHigh", "namespace": "kube-system",
                     "pod": "node-guard-x9k2p", "container": "guard"})
    assert g.startswith("CPU-троттлинг контейнера `guard`")
    assert "`node-guard-x9k2p`" in g and "`kube-system`" in g


def test_gist_node_alert_uses_node_not_ip():
    g = act.gist_ru(NODE_EXP, node="dev-77")
    assert "dev-77" in g
    assert "10.20.30.40" not in g


def test_gist_unknown_alert_falls_back_to_generic():
    g = act.gist_ru({"alertname": "WeirdThing", "namespace": "infra"}, obj="foo")
    assert g == "Сработало правило `WeirdThing` — `foo`"


def test_gist_is_never_empty():
    assert act.gist_ru({}) == "Сработало правило `алерт`"


# ── short_original / humanize_instance ──────────────────────────────────────

def test_short_original_replaces_exporter_ip_with_node():
    text = "Filesystem on /dev/sda1 at 10.20.30.40:9100 has only 4% available space left."
    out = act.short_original(text, NODE_EXP, node="dev-77")
    assert "10.20.30.40" not in out and "at dev-77 has" in out


def test_short_original_without_node_keeps_text():
    labels = {k: v for k, v in NODE_EXP.items() if k != "node"}
    text = "load at 10.20.30.40:9100"
    assert act.short_original(text, labels) == text


def test_short_original_truncates_to_one_line():
    out = act.short_original("a\nb " + "x" * 400, {}, limit=50)
    assert "\n" not in out and len(out) == 50 and out.endswith("…")


# ── card_description ────────────────────────────────────────────────────────

def test_card_description_no_analysis_marks_and_quotes():
    lines = act.card_description(
        labels={"alertname": "KubePodCrashLooping", "namespace": "prod-island1",
                "pod": "auth-service-7f8c4b6cdf-h2x9k"},
        description="Pod prod-island1/auth-service-7f8c4b6cdf-h2x9k is in CrashLoopBackOff.",
        summary="Pod is crash looping.", node=None, obj="auth-service", has_analysis=False,
    )
    assert lines[0].startswith("**Разбора нет.** Под `auth-service-7f8c4b6cdf-h2x9k`")
    assert lines[1].startswith("> Pod prod-island1/")


def test_card_description_with_analysis_has_no_marker():
    lines = act.card_description(
        labels={"alertname": "KubePodCrashLooping", "pod": "p-7f8c4b6cdf-h2x9k"},
        description="x", summary="", node=None, obj=None, has_analysis=True,
    )
    assert "Разбора нет" not in lines[0]


def test_card_description_empty_body_gets_gist_and_labels():
    """У 38 карточек тело было пустым: summary == alertname, description пуст."""
    lines = act.card_description(
        labels={"alertname": "ClickHouseProdReplicaReadonly", "instance": "chi-0:9363",
                "job": "clickhouse"},
        description="", summary="ClickHouseProdReplicaReadonly",
        node=None, obj="ClickHouse", has_analysis=False,
    )
    assert lines[0] == "**Разбора нет.** ClickHouse: реплика ушла в read-only"
    assert lines[1] == "`job=clickhouse` · `instance=chi-0:9363`"


# ── Рендер карточки ─────────────────────────────────────────────────────────

async def _embed(ctx):
    sent = {}

    async def fake_post(self, url, json=None, **_):
        sent["payload"] = json
        resp = MagicMock()
        resp.status_code = 204
        return resp

    with patch("app.services.discord_service.settings.DISCORD_DRY_RUN", False), \
         patch("app.services.discord_service.settings.DISCORD_WEBHOOK_URL",
               "https://example.com/wh"), \
         patch("app.services.discord.service._collect_self_health_summary",
               return_value=None), \
         patch("httpx.AsyncClient.post", new=fake_post):
        await DiscordService().send_enriched_alert([ctx], env="prod")
    return sent["payload"]["embeds"][0]


def _inc(labels, description="", summary=None, severity="warning"):
    return Incident(
        incident_id="card-1", severity=severity, status="firing",
        summary=summary or labels.get("alertname"), description=description,
        namespace=labels.get("namespace") or "", labels={**labels, "severity": severity},
        annotations={}, starts_at="2026-12-17T04:41:00Z",
    )


@pytest.mark.asyncio
async def test_card_namespace_alert_has_system_not_question_mark():
    labels = {"alertname": "ClickHouseProdReplicaLag"}
    embed = await _embed(EnrichedContext(incident=_inc(labels)))
    assert embed["title"].endswith("ClickHouseProdReplicaLag · ClickHouse")
    assert "?" not in embed["title"]
    assert embed["description"].startswith("**Разбора нет.** ClickHouse: реплика отстаёт")


@pytest.mark.asyncio
async def test_card_node_alert_title_node_and_description_without_ip():
    inc = _inc(NODE_EXP, description="Filesystem at 10.20.30.40:9100 has 4% left.")
    ctx = EnrichedContext(incident=inc, service="vm-node-exporter", node="dev-77")
    embed = await _embed(ctx)
    assert embed["title"].endswith("· dev-77")
    assert "10.20.30.40" not in embed["description"]
    assert "Мало места на диске на ноде `dev-77`" in embed["description"]
    # английское описание больше не дублируется в TL;DR
    assert not [f for f in embed["fields"] if f["name"] == "🎯 TL;DR"]


@pytest.mark.asyncio
async def test_card_kill_switch_restores_old_text(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "DISCORD_CARD_RU_GIST_ENABLED", False)
    labels = {"alertname": "ClickHouseProdReplicaLag"}
    embed = await _embed(EnrichedContext(incident=_inc(labels, description="Replica lag high")))
    assert embed["title"].endswith("· ?")
    assert embed["description"] == "Replica lag high"


def test_malformed_probe_url_does_not_break_card():
    from app.services.alert_card_text import system_label
    labels = {"alertname": "ProbeFailed", "instance": "http://[bad", "namespace": "monitoring"}
    # не бросает ValueError и падает обратно на namespace/прочее
    system_label(labels, namespace="monitoring")
