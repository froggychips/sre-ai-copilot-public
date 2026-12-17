"""Самоалерты копилота (Copilot*) — в DISCORD_SELF_WEBHOOK_URL, если задан."""
from __future__ import annotations

import pathlib

import yaml

from app.config import settings
from app.services.discord.routing import enriched_webhook_url, is_self_alert


def test_is_self_alert():
    assert is_self_alert("CopilotSelfHealthWarnStuck")
    assert is_self_alert("CopilotApiDown")
    assert not is_self_alert("KubePodCrashLooping")
    assert not is_self_alert(None)
    assert not is_self_alert("")


def test_self_alert_goes_to_self_webhook(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL", "https://d/general")
    monkeypatch.setattr(settings, "DISCORD_SELF_WEBHOOK_URL", "https://d/self")
    assert enriched_webhook_url("CopilotSelfHealthFailing") == "https://d/self"
    assert enriched_webhook_url("KubePodCrashLooping") == "https://d/general"


def test_self_alert_falls_back_to_general_when_unset(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL", "https://d/general")
    monkeypatch.setattr(settings, "DISCORD_SELF_WEBHOOK_URL", None)
    assert enriched_webhook_url("CopilotSelfHealthFailing") == "https://d/general"


def test_all_copilot_vmrule_alerts_are_self_alerts_with_description():
    """Каждое правило VMRule копилота ловится префиксом и несёт description —
    у CopilotSelfHealthWarnStuck карточка приходила с пустым телом."""
    doc = pathlib.Path(__file__).resolve().parents[1] / "k8s" / "monitoring.yaml"
    rules = [
        r
        for obj in yaml.safe_load_all(doc.read_text(encoding="utf-8"))
        if obj and obj.get("kind") == "VMRule"
        for g in obj["spec"]["groups"]
        for r in g["rules"]
        if "alert" in r
    ]
    assert rules
    for r in rules:
        assert is_self_alert(r["alert"]), r["alert"]
        assert (r.get("annotations") or {}).get("description"), r["alert"]
