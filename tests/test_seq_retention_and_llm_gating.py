"""Кнопка retention Seq, кнопки LLM-карточки и «LLM только без playbook-а».

Разбор пилота LLM 17.12.2026 (prod-island5, SeqStorageNearLimit):
  * карточка без выжившей гипотезы показала «kubectl logs
    unknown-requires-manual-triage -n default» с кнопкой Approve & Run;
  * нажатие дошло до executor_apply, и остановила его сверка namespace,
    а не policy;
  * dry-run для `kubectl logs` упал на неизвестном флаге;
  * семь вызовов модели ушли на алерт с заранее известным разбором.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.api import discord_interactions
from app.core.execution_dsl import ActionType, ExecutionIntent
from app.services import seq_retention_grant as srg

NOW = datetime(2026, 12, 17, 9, 0, tzinfo=timezone.utc)


# ── seq_retention_grant: чистые функции ─────────────────────────────────────


def test_wants_offer_only_prod_firing_known_alert(monkeypatch):
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    labels = {"alertname": "SeqStorageNearLimit"}
    assert srg.wants_offer(labels, "prod-island5", "firing")
    assert not srg.wants_offer(labels, "prod-island5", "resolved")
    assert not srg.wants_offer(labels, "preprod-shared", "firing")
    assert not srg.wants_offer(labels, "squad-3", "firing")
    assert not srg.wants_offer({"alertname": "KubePodCrashLooping"}, "prod-island5")
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", False)
    assert not srg.wants_offer(labels, "prod-island5", "firing")


def test_custom_id_roundtrip_and_validation():
    cid = srg.custom_id("prod-island5", "e978d663f05b13b9")
    assert srg.parse_custom_id(cid) == ("prod-island5", "e978d663f05b13b9")
    assert len(cid) <= 100
    assert srg.parse_custom_id("seq_retention:squad-1:x") is None
    assert srg.parse_custom_id("seq_retention:prod-k5") is None
    assert srg.parse_custom_id("seq_retention:prod-K5;rm:x") is None
    assert srg.parse_custom_id("approve:x:y") is None


def test_offer_payload_has_danger_button():
    p = srg.offer_payload("prod-island5", "inc-1", "занято 90%")
    button = p["components"][0]["components"][0]
    assert button["custom_id"] == "seq_retention:prod-island5:inc-1"
    assert button["style"] == 4
    assert "не вернутся" in p["content"]
    assert p["allowed_mentions"] == {"parse": []}


class _FakeCoreApi:
    """CoreV1Api с одним ConfigMap и optimistic concurrency по resourceVersion."""

    def __init__(self, data=None, conflicts=0):
        self.cm = SimpleNamespace(data=dict(data or {}), metadata=SimpleNamespace(resource_version="1"))
        self.conflicts = conflicts
        self.replaced = 0

    def read_namespaced_config_map(self, name, namespace):
        assert name == "seq-disk-guard-prod-grants" and namespace == "monitoring"
        return SimpleNamespace(data=dict(self.cm.data), metadata=self.cm.metadata)

    def replace_namespaced_config_map(self, name, namespace, body):
        from kubernetes.client.rest import ApiException
        if self.conflicts:
            self.conflicts -= 1
            raise ApiException(status=409)
        self.replaced += 1
        self.cm.data = dict(body.data)


def test_write_grant_creates_with_ttl():
    api = _FakeCoreApi()
    res = srg.write_grant("prod-island5", user_id="42", user_name="yar",
                          incident_id="inc-1", now=NOW, api=api)
    assert res.created
    stored = json.loads(api.cm.data["prod-island5"])
    assert stored == {
        "granted_by": "42", "granted_by_name": "yar",
        "granted_at": "2026-12-17T09:00:00Z", "expires_at": "2026-12-18T09:00:00Z",
        "incident_id": "inc-1",
    }


def test_write_grant_does_not_extend_live_grant():
    live = {"granted_by": "1", "expires_at": "2026-12-17T20:00:00Z"}
    api = _FakeCoreApi({"prod-island5": json.dumps(live)})
    res = srg.write_grant("prod-island5", user_id="42", user_name="yar",
                          incident_id="inc-2", now=NOW, api=api)
    assert not res.created
    assert res.grant["granted_by"] == "1"
    assert api.replaced == 0


def test_write_grant_replaces_expired_and_keeps_other_namespaces():
    old = {"granted_by": "1", "expires_at": "2026-12-16T09:00:00Z"}
    api = _FakeCoreApi({"prod-island5": json.dumps(old), "prod-island7": "{}"})
    res = srg.write_grant("prod-island5", user_id="42", user_name="yar",
                          incident_id="inc-3", now=NOW, api=api)
    assert res.created
    assert set(api.cm.data) == {"prod-island5", "prod-island7"}


def test_write_grant_retries_on_conflict():
    api = _FakeCoreApi(conflicts=1)
    res = srg.write_grant("prod-island5", user_id="42", user_name="yar",
                          incident_id="inc-1", now=NOW, api=api)
    assert res.created and api.replaced == 1


def test_granted_line_mentions_user_and_expiry():
    line = srg.granted_line({"granted_by": "42", "expires_at": "2026-12-18T09:00:00Z"})
    assert "<@42>" in line and "18.12 09:00 UTC" in line
    assert "не продлевает" in srg.already_granted_text({"granted_by_name": "yar"})


# ── Celery-задачи ───────────────────────────────────────────────────────────


def test_offer_task_skips_when_grant_live(monkeypatch):
    from app.workers import tasks
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    with patch.object(srg, "read_grant", return_value={"expires_at": "2999-01-01T00:00:00Z"}), \
         patch.object(srg, "post_offer") as post:
        out = tasks.seq_retention_offer_task.run("prod-island5", "inc-1")
    assert out == {"outcome": "skipped", "reason": "grant_live"}
    post.assert_not_called()


def test_offer_task_dedup_and_release_on_failure(monkeypatch):
    from app.workers import tasks
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    with patch.object(srg, "read_grant", return_value=None), \
         patch.object(srg, "claim_offer", return_value=False), \
         patch.object(srg, "post_offer") as post:
        assert tasks.seq_retention_offer_task.run("prod-island5", "inc-1")["reason"] == "deduplicated"
    post.assert_not_called()
    with patch.object(srg, "read_grant", return_value=None), \
         patch.object(srg, "claim_offer", return_value=True), \
         patch.object(srg, "post_offer", return_value=False), \
         patch.object(srg, "release_offer") as release:
        assert tasks.seq_retention_offer_task.run("prod-island5", "inc-1") == {"outcome": "failed"}
    release.assert_called_once_with("prod-island5")


def test_offer_task_skips_when_grants_unreadable(monkeypatch):
    from app.workers import tasks
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    with patch.object(srg, "read_grant", side_effect=RuntimeError("403")), \
         patch.object(srg, "claim_offer") as claim:
        out = tasks.seq_retention_offer_task.run("prod-island5", "inc-1")
    assert out["reason"] == "grants_unreadable"
    claim.assert_not_called()


def test_grant_task_granted_edits_card_and_followups():
    from app.workers import tasks
    grant = {"granted_by": "42", "expires_at": "2026-12-18T09:00:00Z"}
    with patch.object(srg, "write_grant", return_value=srg.GrantResult(True, grant)), \
         patch.object(srg, "edit_offer") as edit, patch.object(srg, "followup") as fu:
        out = tasks.seq_retention_grant_task.run(
            "prod-island5", "inc-1", "42", "yar", interaction_token="tok",
            channel_id="ch", message_id="m", original_content="🛠 Seq",
        )
    assert out["outcome"] == "granted"
    edit.assert_called_once()
    assert edit.call_args.args[:3] == ("ch", "m", "🛠 Seq")
    assert "<@42>" in fu.call_args.args[1]


def test_grant_task_already_granted_answers_without_edit():
    from app.workers import tasks
    grant = {"granted_by_name": "other", "expires_at": "2026-12-17T20:00:00Z"}
    with patch.object(srg, "write_grant", return_value=srg.GrantResult(False, grant)), \
         patch.object(srg, "edit_offer") as edit, patch.object(srg, "followup") as fu:
        out = tasks.seq_retention_grant_task.run("prod-island5", "inc-1", "42", "yar",
                                                 interaction_token="tok")
    assert out == {"outcome": "already_granted"}
    edit.assert_not_called()
    assert "Уже разрешено" in fu.call_args.args[1]


def test_grant_task_failure_reports_and_does_not_raise():
    from app.workers import tasks
    with patch.object(srg, "write_grant", side_effect=RuntimeError("boom")), \
         patch.object(srg, "followup") as fu:
        out = tasks.seq_retention_grant_task.run("prod-island5", "inc-1", "42", "yar",
                                                 interaction_token="tok")
    assert out["outcome"] == "failed"
    assert "Retention не тронут" in fu.call_args.args[1]


# ── Нажатие кнопки ──────────────────────────────────────────────────────────


def _payload(custom_id: str, user_id: str = "42") -> dict:
    return {
        "type": 3,
        "data": {"custom_id": custom_id},
        "member": {"user": {"id": user_id, "username": "yar"}, "roles": []},
        "token": "tok-abc",
        "channel_id": "ch-1",
        "message": {"id": "msg-1", "channel_id": "ch-1", "content": "🛠 Seq"},
    }


async def _click(payload: dict) -> dict:
    request = MagicMock()
    request.body = AsyncMock(return_value=json.dumps(payload).encode())
    with patch.object(discord_interactions, "_verify_signature", return_value=True), \
         patch.object(discord_interactions.settings, "DISCORD_PUBLIC_KEY", "deadbeef"):
        return await discord_interactions.discord_interactions(
            request, x_signature_ed25519="00" * 64, x_signature_timestamp="0",
        )


@pytest.mark.asyncio
async def test_click_disabled_flag(monkeypatch):
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", False)
    resp = await _click(_payload("seq_retention:prod-island5:inc-1"))
    assert "отключена" in resp["data"]["content"]


@pytest.mark.asyncio
async def test_click_unauthorized_denied(monkeypatch):
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    monkeypatch.setattr(discord_interactions.settings, "DISCORD_APPROVERS_USER_IDS", "1")
    monkeypatch.setattr(discord_interactions.settings, "DISCORD_APPROVERS_ROLE_IDS", "")
    from app.workers.tasks import seq_retention_grant_task
    with patch.object(seq_retention_grant_task, "apply_async") as aa:
        resp = await _click(_payload("seq_retention:prod-island5:inc-1", user_id="999"))
    assert "not authorized" in resp["data"]["content"]
    aa.assert_not_called()


@pytest.mark.asyncio
async def test_click_authorized_enqueues_and_defers(monkeypatch):
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    monkeypatch.setattr(discord_interactions.settings, "DISCORD_APPROVERS_USER_IDS", "42")
    monkeypatch.setattr(discord_interactions.settings, "DISCORD_APPROVAL_RATE_LIMIT_PER_HOUR", 0)
    from app.workers.tasks import seq_retention_grant_task
    with patch.object(seq_retention_grant_task, "apply_async") as aa:
        resp = await _click(_payload("seq_retention:prod-island5:inc-1"))
    assert resp["type"] == discord_interactions._DEFERRED_CHANNEL_MESSAGE
    aa.assert_called_once()
    assert aa.call_args.kwargs["args"] == ["prod-island5", "inc-1", "42", "yar"]
    assert aa.call_args.kwargs["kwargs"]["message_id"] == "msg-1"
    assert aa.call_args.kwargs["kwargs"]["original_content"] == "🛠 Seq"


@pytest.mark.asyncio
async def test_click_malformed_namespace_rejected(monkeypatch):
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)
    resp = await _click(_payload("seq_retention:squad-1:inc-1"))
    assert "Неверный формат" in resp["data"]["content"]


# ── Постановка карточек из /enrich-and-forward ──────────────────────────────


@pytest.mark.asyncio
async def test_enqueue_offers_once_per_namespace(monkeypatch):
    from app.api import webhooks
    from app.workers.tasks import seq_retention_offer_task
    monkeypatch.setattr(srg.settings, "SEQ_RETENTION_BUTTON_ENABLED", True)

    def inc(ns, name="SeqStorageNearLimit", status="firing"):
        return SimpleNamespace(namespace=ns, labels={"alertname": name, "namespace": ns},
                               status=status, incident_id=f"i-{ns}",
                               annotations={"summary": "90%"})

    with patch.object(seq_retention_offer_task, "apply_async") as aa:
        n = await webhooks._enqueue_seq_retention_offers([
            inc("prod-island5"), inc("prod-island5"), inc("squad-1"),
            inc("prod-island7", name="KubePodCrashLooping"),
        ])
    assert n == 1
    assert aa.call_args.kwargs["args"] == ["prod-island5", "i-prod-island5", "90%"]


# ── LLM только без playbook-а ───────────────────────────────────────────────


def test_scope_skips_known_template_and_playbook(monkeypatch):
    from app.workers import pipeline_scope as ps
    monkeypatch.setattr(ps.settings, "LLM_ONLY_WHEN_NO_PLAYBOOK", True)
    monkeypatch.setattr(ps.settings, "LLM_KNOWN_TEMPLATE_ALERTNAMES", ["SeqStorageNearLimit"])
    base = {"severity": "warning", "namespace": "prod-island5"}
    seq = ps.check_scope({**base, "labels": {"alertname": "SeqStorageNearLimit"}})
    assert not seq.in_scope and seq.reason == "playbook_matched:known_template"
    crash = ps.check_scope({**base, "labels": {"alertname": "KubePodCrashLooping"}})
    assert not crash.in_scope and crash.reason == "playbook_matched:playbook"
    other = ps.check_scope({**base, "labels": {"alertname": "TownGrainhostDeadlock"}})
    assert other.in_scope
    monkeypatch.setattr(ps.settings, "LLM_ONLY_WHEN_NO_PLAYBOOK", False)
    assert ps.check_scope({**base, "labels": {"alertname": "SeqStorageNearLimit"}}).in_scope


def test_scope_disabled_playbook_does_not_count(monkeypatch):
    """scale_out_cpu_throttled_deployment выключен — CPUThrottlingHigh идёт в LLM."""
    from app.workers import pipeline_scope as ps
    monkeypatch.setattr(ps.settings, "LLM_ONLY_WHEN_NO_PLAYBOOK", True)
    monkeypatch.setattr(ps.settings, "LLM_KNOWN_TEMPLATE_ALERTNAMES", [])
    assert ps.playbook_coverage({"labels": {"alertname": "CPUThrottlingHigh"}}) is None


def test_scope_registry_error_fails_open(monkeypatch):
    from app.workers import pipeline_scope as ps
    monkeypatch.setattr(ps.settings, "LLM_ONLY_WHEN_NO_PLAYBOOK", True)
    monkeypatch.setattr(ps.settings, "LLM_KNOWN_TEMPLATE_ALERTNAMES", [])
    with patch("app.remediation.bridge._candidate_alertnames", side_effect=RuntimeError):
        assert ps.playbook_coverage({"labels": {"alertname": "KubePodCrashLooping"}}) is None


@pytest.mark.asyncio
async def test_webhook_logs_and_counts_playbook_skip(monkeypatch):
    from app.api import webhooks
    from app.metrics import LLM_SKIPPED_PLAYBOOK
    from app.models.incident import AlertManagerWebhook
    monkeypatch.setattr(webhooks.settings, "LLM_ONLY_WHEN_NO_PLAYBOOK", True)
    monkeypatch.setattr(webhooks.settings, "LLM_KNOWN_TEMPLATE_ALERTNAMES", ["SeqStorageNearLimit"])
    payload = AlertManagerWebhook.model_validate({
        "version": "4", "groupKey": "g", "status": "firing", "receiver": "sre-ai-llm",
        "groupLabels": {}, "commonLabels": {}, "commonAnnotations": {}, "externalURL": "",
        "alerts": [{
            "status": "firing",
            "labels": {"alertname": "SeqStorageNearLimit", "namespace": "prod-island5",
                       "severity": "warning"},
            "annotations": {"summary": "Seq 90%"},
            "startsAt": "2026-12-17T08:00:00Z", "endsAt": "0001-01-01T00:00:00Z",
            "generatorURL": "", "fingerprint": "abc",
        }],
    })
    before = LLM_SKIPPED_PLAYBOOK.labels(reason="known_template",
                                         alertname="SeqStorageNearLimit")._value.get()
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None
    with patch.object(webhooks, "async_process_incident") as proc:
        out = await webhooks.alertmanager_webhook(payload, db=db)
    after = LLM_SKIPPED_PLAYBOOK.labels(reason="known_template",
                                        alertname="SeqStorageNearLimit")._value.get()
    assert out["alerts"][0]["task_id"] == "out_of_scope"
    assert out["alerts"][0]["reason"] == "playbook_matched:known_template"
    assert after == before + 1
    proc.delay.assert_not_called()
    db.add.assert_not_called()


# ── Карточка LLM-пайплайна ──────────────────────────────────────────────────


def _intent(ns: str) -> ExecutionIntent:
    return ExecutionIntent(action=ActionType.RESTART_DEPLOYMENT, resource_type="deployment",
                           resource_name="town-service", namespace=ns, risk="low")


async def _render_card(monkeypatch, *, namespace: str, cause: str, intent_ns: str):
    from app.services.discord import dedup as _dedup_state
    from app.services.discord_service import DiscordService
    _dedup_state._recent_incidents.clear()
    _dedup_state._recent_by_alertname.clear()
    _dedup_state._recent_enriched.clear()
    monkeypatch.setattr("app.config.settings.DISCORD_DRY_RUN", False)
    monkeypatch.setattr("app.config.settings.DISCORD_BOT_TOKEN", "bot")
    monkeypatch.setattr("app.config.settings.DISCORD_INCIDENT_CHANNEL_ID", "123")
    monkeypatch.setattr("app.config.settings.DISCORD_WEBHOOK_URL", "https://example/test")
    monkeypatch.setattr("app.config.settings.EXECUTOR_APPROVAL_ENABLED", True)
    captured: list = []

    class FakeClient:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None, headers=None):
            captured.append(json)
            r = MagicMock()
            r.status_code = 200
            r.json = lambda: {"id": "1"}
            return r

    with patch("httpx.AsyncClient", FakeClient):
        await DiscordService().send_incident_report(
            incident_id=f"inc-{namespace}-{bool(cause)}", alertname="TestAlert",
            namespace=namespace, pod=None, service="town-service", node=None,
            severity="warning", cause=cause, resolution_quality="unresolved",
            synthesis="text", execution_intent=_intent(intent_ns),
            executor_result={"status": "dry_run_ok"},
        )
    assert len(captured) == 1
    payload = captured[0]
    fields = {f["name"] for f in payload["embeds"][0]["fields"]}
    cids = {c["custom_id"] for row in payload["components"] for c in row["components"]}
    return fields, cids


@pytest.mark.asyncio
async def test_card_without_hypothesis_has_no_action_block(monkeypatch):
    fields, cids = await _render_card(monkeypatch, namespace="squad-1", cause="", intent_ns="squad-1")
    assert not any("Proposed action" in f for f in fields)
    assert "Dry-run verdict" not in fields
    assert not any(c.startswith(("approve:", "apply:")) for c in cids)


@pytest.mark.asyncio
async def test_card_prod_shows_advice_without_buttons(monkeypatch):
    fields, cids = await _render_card(monkeypatch, namespace="prod-island5", cause="disk full",
                                      intent_ns="prod-island5")
    assert any("Proposed action" in f for f in fields)
    assert not any(c.startswith(("approve:", "decline:", "apply:")) for c in cids)


@pytest.mark.asyncio
async def test_card_squad_with_cause_keeps_buttons(monkeypatch):
    fields, cids = await _render_card(monkeypatch, namespace="squad-1", cause="crashloop",
                                      intent_ns="squad-1")
    assert any(c.startswith("approve:") for c in cids)
    assert any(c.startswith("apply:") for c in cids)


# ── Executor: policy до сверки namespace ────────────────────────────────────


def test_executor_policy_gate_runs_before_namespace_binding(monkeypatch):
    """Intent на тот же prod-ns, что у инцидента: отказ policy, а не дальше."""
    from app.services import executor_apply
    from app.services.intent_signature import compute_signature

    session = MagicMock()
    query = session.query.return_value.filter.return_value
    query.with_for_update.return_value = query
    monkeypatch.setattr(executor_apply, "SessionLocal", lambda: session)
    monkeypatch.setattr(executor_apply, "_load_attempt", lambda db, incident_id: None)
    intent = _intent("prod-island5").model_dump(mode="json")
    rec = MagicMock()
    rec.analysis = {"execution_intent": intent, "executor_result": {"status": "dry_run_ok"}}
    rec.data = {"namespace": "prod-island5"}
    rec.created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    query.first.return_value = rec

    class _Approved:
        status = "approved"
        decided_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=5)

    with patch.object(executor_apply, "_load_approval", return_value=_Approved()), \
         patch.object(executor_apply.k8s_service, "execute_intent") as ex:
        out = executor_apply.apply_intent(
            "inc-prod", "42", compute_signature(ExecutionIntent.model_validate(intent)),
        )
    assert out["ok"] is False and out["reason"].startswith("policy_block:")
    ex.assert_not_called()


def test_executor_foreign_prod_intent_refused_by_policy_not_mismatch(monkeypatch):
    """Intent в prod при инциденте в squad: раньше namespace_mismatch, теперь policy."""
    from app.services import executor_apply
    from app.services.intent_signature import compute_signature

    session = MagicMock()
    query = session.query.return_value.filter.return_value
    query.with_for_update.return_value = query
    monkeypatch.setattr(executor_apply, "SessionLocal", lambda: session)
    monkeypatch.setattr(executor_apply, "_load_attempt", lambda db, incident_id: None)
    intent = _intent("default").model_dump(mode="json")
    rec = MagicMock()
    rec.analysis = {"execution_intent": intent, "executor_result": {"status": "dry_run_ok"}}
    rec.data = {"namespace": "prod-island5"}
    rec.created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    query.first.return_value = rec

    class _Approved:
        status = "approved"
        decided_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=5)

    with patch.object(executor_apply, "_load_approval", return_value=_Approved()):
        out = executor_apply.apply_intent(
            "inc-def", "42", compute_signature(ExecutionIntent.model_validate(intent)),
        )
    assert out["reason"].startswith("policy_block:")


# ── Dry-run для читающих действий ───────────────────────────────────────────


@pytest.mark.asyncio
async def test_stage_executor_skips_read_only_actions():
    from app.workers.pipeline import IncidentPipeline
    pl = IncidentPipeline.__new__(IncidentPipeline)
    pl.incident_id = "x"
    pl.execution_intent = ExecutionIntent(action=ActionType.GET_LOGS, resource_type="pod",
                                          resource_name="seq-0", namespace="prod-island5",
                                          risk="low")
    pl.executor_result = None
    pl.traces = []
    pl.root_span = MagicMock()
    with patch("app.workers.pipeline.settings") as s, \
         patch("app.services.k8s_service.k8s_service.execute_intent") as ex:
        s.EXECUTOR_ENABLED = True
        await pl.stage_executor()
    assert pl.executor_result == {"status": "skipped", "reason": "read_only_action"}
    ex.assert_not_called()
