"""Детерминированный мост правила → playbook → карточка (app/remediation/bridge.py).

Проверяем:
  * факты состояния пода (K8sFacts) дают preconditions restart_crashloop_deployment;
    exit по сигналу / нет снимка — playbook не матчится (fail-closed);
  * squad → approve → intent из plan.steps → карточка с approve:/decline:
    в канал, подпись = подпись intent-а в БД, запись в kg_remediation_decisions;
  * prod → block → строка в обычной карточке, без кнопок и без карточки;
  * дедуп (playbook, uid, incarnation) на 6 ч — Redis и фолбэк по БД;
  * флаг выключен → мост не вызывается, /store как в 1.0.29;
  * клик по карточке моста: чужой — отказ + audit, intent не исполняется;
    из allowlist — executor получает задачу;
  * apply-путь сверяет intent моста со снимком без binding-флага;
  * итог verify дописывается в ту же карточку.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.diagnostics.facts import Fact, FactStore
from app.models.incident import Incident
from app.remediation import bridge
from app.remediation.matcher import match_playbooks
from app.remediation.verification import TargetSnapshot
from app.services.alert_enrichment import EnrichedContext

_PLAYBOOK = "restart_crashloop_deployment"


@pytest.fixture(autouse=True)
def _registry_with_disabled(monkeypatch):
    """Логику моста для scale_out проверяем, хотя в реестре он выключен
    (`enabled: false` с 17.12.2026): реестр — со всеми playbook-ами."""
    from app.remediation import matcher
    from app.remediation.playbook import load_registry
    full = load_registry(include_disabled=True)
    monkeypatch.setattr(matcher, "default_registry", lambda: full)
    bridge._candidate_alertnames.cache_clear()
    yield
    bridge._candidate_alertnames.cache_clear()


# ── фикстуры ──────────────────────────────────────────────────────────────

class _FakeRedis:
    def __init__(self) -> None:
        self.store: dict = {}
        self.ttl: dict = {}

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.store:
            return None
        self.store[key] = value
        self.ttl[key] = ex
        return True

    def delete(self, key):
        self.store.pop(key, None)
        self.ttl.pop(key, None)

    def expire_short_claims(self, window: int) -> None:
        """«Прошло время»: claim-ы с TTL короче окна дедупа истекли."""
        for key in [k for k, ex in self.ttl.items() if ex is not None and ex < window]:
            self.delete(key)


@pytest.fixture
def fake_redis(monkeypatch):
    r = _FakeRedis()
    monkeypatch.setattr(bridge, "_redis", lambda: r)
    return r


@pytest.fixture
def db():
    from app.database import Base
    from app.knowledge_graph import schema  # noqa: F401
    from app.remediation import models  # noqa: F401

    # run_bridge уводит plan_proposals в to_thread с той же сессией (как
    # enrich_alert_async) — SQLite должен это пережить.
    engine = create_engine("sqlite:///:memory:", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture
def bridge_on(monkeypatch):
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
    monkeypatch.setattr(settings, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(settings, "EXECUTOR_APPROVAL_ENABLED", True)
    monkeypatch.setattr(settings, "DISCORD_DRY_RUN", False)


def _incident(namespace: str = "squad-7-k5", fp: str = "fp-crash-1") -> Incident:
    return Incident(
        incident_id=fp,
        severity="warning",
        status="firing",
        summary="crashloop",
        description="Pod is in waiting state (reason: CrashLoopBackOff).",
        namespace=namespace,
        labels={
            "alertname": "KubePodCrashLooping",
            "namespace": namespace,
            "pod": "town-service-6c6cd4df-8hx9c",
            "container": "town-service",
        },
        annotations={},
        starts_at="2026-10-30T10:00:00Z",
    )


def _ctx(namespace: str = "squad-7-k5", fp: str = "fp-crash-1") -> EnrichedContext:
    return EnrichedContext(
        incident=_incident(namespace, fp),
        service="town-service",
        pod_name="town-service-6c6cd4df-8hx9c",
        rule_facts=[
            # Как отдаёт enrich_alert: crashloop из kg_pod_events, деплоев нет.
            Fact(kind="crashloop", observed=True, confidence=0.85,
                 evidence={"reason": "BackOff"}, subject="town-service-6c6cd4df-8hx9c"),
            Fact(kind="recent_deploy", observed=False, confidence=0.9),
        ],
    )


def _snap(exit_code: int = 1, reason: str = "Error", error=None):
    return SimpleNamespace(
        text="Unhealthy pods: none",
        container_terminated={
            "town-service-6c6cd4df-8hx9c": {
                "reason": reason, "exit_code": exit_code,
                "message": "", "container": "town-service",
            },
        },
        pod_events=[],
        error=error,
    )


def _facts(ctx: EnrichedContext, snap=None) -> FactStore:
    store = FactStore(list(ctx.rule_facts))
    store.extend(bridge.pod_state_facts(ctx, _snap() if snap is None else snap))
    return store


# ── факты → совпадение ────────────────────────────────────────────────────

def test_pod_state_facts_satisfy_restart_playbook():
    ctx = _ctx()
    facts = _facts(ctx)
    crash = [f for f in facts.by_kind("process_crash") if f.verdict == "found"]
    assert crash and crash[0].evidence["exit_code"] == 1
    assert {f.verdict for f in facts.by_kind("oom_killed")} == {"absent"}
    matched = match_playbooks(alertname="KubePodCrashLooping", facts=facts)
    assert [pb.name for pb in matched] == [_PLAYBOOK]


def test_rule_facts_alone_do_not_match():
    """Без состояния пода (как было на прод-пути) preconditions не выполнены."""
    ctx = _ctx()
    assert match_playbooks(alertname="KubePodCrashLooping",
                           facts=FactStore(list(ctx.rule_facts))) == []


@pytest.mark.parametrize("exit_code", [139, 134])
def test_signal_crash_excluded(exit_code):
    ctx = _ctx()
    facts = _facts(ctx, _snap(exit_code=exit_code))
    assert match_playbooks(alertname="KubePodCrashLooping", facts=facts) == []


_DOTNET_LOG = (
    "Logs town-service-6c6cd4df-8hx9c (previous, tail 200):\n"
    "[03:48:00 ERR] Error occurred during construction of statics cache\n"
    "Unhandled exception. System.OperationCanceledException: The operation was canceled.\n"
    "   at Program.<Main>(String[] args)\n"
)


@pytest.mark.parametrize("exit_code", [139, 134])
def test_dotnet_unhandled_exception_behind_signal_matches(exit_code):
    """17.12.2026: .NET-сервисы стендов падают 139 после «Unhandled
    exception.» — это управляемое исключение, не нативный SIGSEGV."""
    ctx = _ctx()
    snap = _snap(exit_code=exit_code)
    snap.text = _DOTNET_LOG
    facts = _facts(ctx, snap)
    [crash] = [f for f in facts.by_kind("process_crash") if f.verdict == "found"]
    assert crash.evidence["crash_origin"] == "managed_transient"
    assert crash.evidence["managed_exception"] == "System.OperationCanceledException"
    assert [pb.name for pb in match_playbooks(
        alertname="KubePodCrashLooping", facts=facts)] == [_PLAYBOOK]


def test_dotnet_di_exception_behind_signal_does_not_match():
    ctx = _ctx()
    snap = _snap(exit_code=134)
    snap.text = ("Unhandled exception. System.InvalidOperationException: Unable to "
                 "resolve service for type 'IStatics'\n")
    facts = _facts(ctx, snap)
    [crash] = [f for f in facts.by_kind("process_crash") if f.verdict == "found"]
    assert crash.evidence["crash_origin"] == "managed_exception"
    assert match_playbooks(alertname="KubePodCrashLooping", facts=facts) == []


def test_application_phrase_is_not_runtime_marker():
    """«unhandled exception» внутри строки приложения — не маркер рантайма."""
    ctx = _ctx()
    snap = _snap(exit_code=139)
    snap.text = "[10:00:00 ERR] handler: Unhandled exception. System.Exception: boom\n"
    facts = _facts(ctx, snap)
    [crash] = [f for f in facts.by_kind("process_crash") if f.verdict == "found"]
    assert crash.evidence["crash_origin"] == "native_signal"
    assert match_playbooks(alertname="KubePodCrashLooping", facts=facts) == []


def test_plain_exit_is_marked_exit_code_origin():
    facts = _facts(_ctx())
    [crash] = [f for f in facts.by_kind("process_crash") if f.verdict == "found"]
    assert crash.evidence["crash_origin"] == "exit_code"


def test_precondition_miss_is_counted(db):
    """Отказ по preconditions виден в remediation_bridge_skipped_total."""
    from app.metrics import REMEDIATION_BRIDGE_SKIPPED

    def skipped() -> float:
        return REMEDIATION_BRIDGE_SKIPPED.labels(
            reason="precondition_process_crash", playbook=_PLAYBOOK,
            target_kind="Deployment")._value.get()

    ctx = _ctx()
    before = skipped()
    assert bridge.plan_proposals(ctx, _facts(ctx, _snap(exit_code=139)), db) == []
    assert skipped() == before + 1


def test_k8s_snapshot_failure_is_unknown_not_absent():
    ctx = _ctx()
    facts = _facts(ctx, SimpleNamespace(text="", container_terminated={},
                                        pod_events=[], error="ApiException"))
    assert "unknown" in {f.verdict for f in facts.by_kind("oom_killed")}
    assert match_playbooks(alertname="KubePodCrashLooping", facts=facts) == []


def test_k8s_facts_counts_running_crashloop_pod_as_unhealthy():
    from app.context.k8s_facts import _has_bad_waiting
    waiting = SimpleNamespace(state=SimpleNamespace(
        waiting=SimpleNamespace(reason="CrashLoopBackOff")))
    starting = SimpleNamespace(state=SimpleNamespace(
        waiting=SimpleNamespace(reason="ContainerCreating")))
    running = SimpleNamespace(state=SimpleNamespace(waiting=None))
    assert _has_bad_waiting([running, waiting]) is True
    assert _has_bad_waiting([running, starting]) is False
    assert _has_bad_waiting(None) is False


# ── план и политика ───────────────────────────────────────────────────────

def test_plan_squad_is_approve_with_server_built_intent(db):
    ctx = _ctx()
    [p] = bridge.plan_proposals(ctx, _facts(ctx), db)
    assert p.playbook == _PLAYBOOK
    assert p.mode == "approve"
    assert p.tier == "squad"
    assert p.intent.action.value == "restart_deployment"
    assert p.intent.resource_name == "town-service"
    assert p.intent.namespace == "squad-7-k5"
    assert p.intent.playbook == _PLAYBOOK
    assert p.intent.playbook_match == p.snapshot["entries"][0]["binding"]
    assert "rollout" in p.command_preview and "restart" in p.command_preview


def test_plan_prod_is_blocked(db):
    ctx = _ctx(namespace="prod-island5")
    [p] = bridge.plan_proposals(ctx, _facts(ctx), db)
    assert p.mode == "block"
    assert p.blocked_line() == f"playbook `{_PLAYBOOK}`: заблокирован policy (prod)"


def test_gate_checks_bridge_snapshot_without_binding_flag(db, monkeypatch):
    from app.remediation.executor_gate import PolicyMode, evaluate_intent_gate
    monkeypatch.setattr(settings, "REMEDIATION_PLAYBOOK_BINDING_ENABLED", False)
    ctx = _ctx()
    [p] = bridge.plan_proposals(ctx, _facts(ctx), db)
    ok = evaluate_intent_gate(p.intent, match_snapshot=p.snapshot, require_binding=True)
    assert ok.mode == PolicyMode.APPROVE
    tampered = json.loads(json.dumps(p.snapshot))
    tampered["entries"][0]["plan"].append({"action": "scale_deployment", "params": {}})
    bad = evaluate_intent_gate(p.intent, match_snapshot=tampered, require_binding=True)
    assert bad.mode == PolicyMode.BLOCK
    assert bad.reasons[0]["reason"] == "snapshot_tampered"
    # Без require_binding (LLM-путь, флаг выключен) — прежнее поведение.
    legacy = evaluate_intent_gate(p.intent, match_snapshot=tampered)
    assert legacy.mode == PolicyMode.APPROVE


def test_apply_path_requires_binding_for_bridge_records():
    assert bridge.is_bridge_analysis({"source": bridge.BRIDGE_SOURCE}) is True
    assert bridge.is_bridge_analysis({"execution_intent": {}}) is False
    assert bridge.is_bridge_analysis(None) is False


# ── run_bridge: карточка / блок / дедуп ───────────────────────────────────

def _live(uid: str = "uid-1") -> TargetSnapshot:
    return TargetSnapshot(kind="deployment", namespace="squad-7-k5",
                          name="town-service", uid=uid, replicas_desired=1)


def _run(db, ctx, *, send=None, live=None, dry_status="dry_run_ok", card_key=None,
         snap=None):
    """Мост через Celery-задачу `remediation_bridge`, как в проде.

    Задача получает сериализованный Incident, открывает свою сессию
    (подменяем на тестовую) и обогащает алерт сама (подменяем на готовый ctx).
    """
    from app.workers.tasks import remediation_bridge_task

    send = send or AsyncMock(return_value={"id": "m-1", "channel_id": "c-1"})
    facts = _facts(ctx, snap)
    with patch.object(bridge, "collect_facts", AsyncMock(return_value=facts)), \
         patch("app.database.SessionLocal", return_value=db), \
         patch("app.services.alert_enrichment.enrich_alert_async",
               AsyncMock(return_value=ctx)), \
         patch("app.remediation.verification.snapshot_target",
               return_value=live or _live()), \
         patch.object(bridge, "_dry_run",
                      return_value={"status": dry_status,
                                    "dry_run_at": datetime.now().isoformat()}), \
         patch("app.services.discord_service.DiscordService.send_remediation_proposal",
               send):
        outcomes = remediation_bridge_task(
            ctx.incident.model_dump(mode="json"), card_key=card_key,
        )
    return outcomes, send


def test_squad_match_posts_card_with_buttons(db, bridge_on, fake_redis):
    from app.database import IncidentRecord
    from app.remediation.models import RemediationDecision
    from app.services.intent_signature import compute_signature
    from app.core.execution_dsl import ExecutionIntent

    outcomes, send = _run(db, _ctx())
    assert outcomes == [{"playbook": _PLAYBOOK, "mode": "approve",
                         "outcome": bridge.OUTCOME_PROPOSED}]
    send.assert_awaited_once()
    payload = send.await_args.args[0]
    buttons = payload["components"][0]["components"]
    approve_id, decline_id = buttons[0]["custom_id"], buttons[1]["custom_id"]
    _, incident_id, sig = approve_id.split(":", 2)
    assert decline_id == f"decline:{incident_id}:{sig}"
    assert payload["allowed_mentions"] == {"parse": []}

    record = db.query(IncidentRecord).filter_by(incident_id=incident_id).one()
    assert record.status == "APPROVAL_PENDING"
    assert record.analysis["source"] == bridge.BRIDGE_SOURCE
    assert record.analysis["executor_result"]["status"] == "dry_run_ok"
    assert record.analysis["bridge_card"] == {"id": "m-1", "channel_id": "c-1"}
    stored = ExecutionIntent.model_validate(record.analysis["execution_intent"])
    assert compute_signature(stored) == sig
    assert record.data["namespace"] == "squad-7-k5"

    decision = db.query(RemediationDecision).filter_by(incident_id=incident_id).one()
    assert decision.decision == "approve"
    assert decision.selected_playbook == _PLAYBOOK
    assert decision.target_ref["uid"] == "uid-1"


def test_prod_block_is_recorded_but_not_advertised_in_card(db, bridge_on, fake_redis):
    """prod/preprod/system: block — исход по определению. Решение пишется,
    а строки «заблокирован policy» в карточке нет: кнопки там не будет никогда."""
    from app.remediation.models import RemediationDecision
    ctx = _ctx(namespace="prod-island5")
    outcomes, send = _run(db, ctx)
    assert outcomes[0]["outcome"] == bridge.OUTCOME_BLOCKED
    send.assert_not_awaited()
    assert not ctx.extras.get("remediation_lines")
    rows = db.query(RemediationDecision).all()
    assert [(r.selected_playbook, r.decision) for r in rows] == [(_PLAYBOOK, "block")]


def _data_plane_ctx() -> EnrichedContext:
    pod = "message-db-backup-cc4696c69-dzzqd"
    ctx = _ctx()
    ctx.service = "message-db-backup"
    ctx.pod_name = pod
    ctx.incident.labels["pod"] = pod
    ctx.incident.labels["container"] = "message-db-backup"
    for f in ctx.rule_facts:
        f.subject = pod
    return ctx


def test_squad_data_plane_block_still_explained_in_card(db, bridge_on, fake_redis):
    ctx = _data_plane_ctx()
    snap = _snap()
    snap.container_terminated = {ctx.pod_name: dict(snap.container_terminated[
        "town-service-6c6cd4df-8hx9c"], container="message-db-backup")}
    outcomes, send = _run(db, ctx, snap=snap)
    assert outcomes and outcomes[0]["outcome"] == bridge.OUTCOME_BLOCKED
    send.assert_not_awaited()
    assert ctx.extras["remediation_lines"] == [
        f"playbook `{_PLAYBOOK}`: заблокирован policy (squad)"
    ]


@pytest.mark.asyncio
async def test_blocked_line_rendered_in_enriched_card(bridge_on):
    from app.services.discord_service import DiscordService
    ctx = _ctx(namespace="prod-island5")
    ctx.extras["remediation_lines"] = [f"playbook `{_PLAYBOOK}`: заблокирован policy (prod)"]
    sent: dict = {}

    async def fake_post(self, url, json=None, **_):
        sent["payload"] = json
        resp = MagicMock()
        resp.status_code = 204
        return resp

    with patch("app.services.discord_service.settings.DISCORD_WEBHOOK_URL",
               "https://example.com/wh"), \
         patch("httpx.AsyncClient.post", new=fake_post):
        await DiscordService().send_enriched_alert([ctx], env="prod")
    payload = sent["payload"]
    assert "components" not in payload
    fields = {f["name"]: f["value"] for f in payload["embeds"][0]["fields"]}
    assert "заблокирован policy (prod)" in fields["Remediation"]


@pytest.mark.asyncio
async def test_enriched_card_has_no_remediation_field_without_bridge():
    from app.services.discord_service import DiscordService
    sent: dict = {}

    async def fake_post(self, url, json=None, **_):
        sent["payload"] = json
        resp = MagicMock()
        resp.status_code = 204
        return resp

    with patch("app.services.discord_service.settings.DISCORD_DRY_RUN", False), \
         patch("app.services.discord_service.settings.DISCORD_WEBHOOK_URL",
               "https://example.com/wh"), \
         patch("httpx.AsyncClient.post", new=fake_post):
        await DiscordService().send_enriched_alert([_ctx(namespace="prod-island5")], env="prod")
    names = [f["name"] for f in sent["payload"]["embeds"][0]["fields"]]
    assert "Remediation" not in names


def test_repeat_within_window_is_silent(db, bridge_on, fake_redis):
    first, send1 = _run(db, _ctx(fp="fp-a"))
    # Новый батч того же алерта (AM пере-шлёт через repeat_interval), даже
    # с другим fingerprint-ом — та же цель (uid) и тот же playbook.
    second, send2 = _run(db, _ctx(fp="fp-b"))
    assert first[0]["outcome"] == bridge.OUTCOME_PROPOSED
    assert second[0]["outcome"] == bridge.OUTCOME_DEDUPLICATED
    send2.assert_not_awaited()
    # Пересозданная цель (другой uid) — новое предложение.
    third, send3 = _run(db, _ctx(fp="fp-c"), live=_live(uid="uid-2"))
    assert third[0]["outcome"] == bridge.OUTCOME_PROPOSED
    send3.assert_awaited_once()


def test_dedup_falls_back_to_decisions_without_redis(db, bridge_on, monkeypatch):
    from app.remediation.models import RemediationDecision
    monkeypatch.setattr(bridge, "_redis", lambda: None)
    first, _ = _run(db, _ctx(fp="fp-a"))
    second, send2 = _run(db, _ctx(fp="fp-b"))
    assert first[0]["outcome"] == bridge.OUTCOME_PROPOSED
    assert second[0]["outcome"] == bridge.OUTCOME_DEDUPLICATED
    send2.assert_not_awaited()
    # Окно 6 ч прошло — снова предлагаем.
    for row in db.query(RemediationDecision).all():
        row.created_at = datetime.utcnow() - timedelta(hours=7)
    db.commit()
    third, send3 = _run(db, _ctx(fp="fp-c"))
    assert third[0]["outcome"] == bridge.OUTCOME_PROPOSED
    send3.assert_awaited_once()


@pytest.mark.parametrize("redis_up", [True, False])
def test_failed_post_releases_claim(db, bridge_on, fake_redis, monkeypatch, redis_up):
    from app.database import IncidentRecord
    if not redis_up:
        monkeypatch.setattr(bridge, "_redis", lambda: None)
    first, _ = _run(db, _ctx(fp="fp-a"), send=AsyncMock(return_value=None))
    assert db.query(IncidentRecord).count() == 0
    assert first[0]["outcome"] == bridge.OUTCOME_POST_FAILED
    second, send2 = _run(db, _ctx(fp="fp-b"))
    assert second[0]["outcome"] == bridge.OUTCOME_PROPOSED
    send2.assert_awaited_once()


def test_failed_dry_run_posts_nothing(db, bridge_on, fake_redis):
    outcomes, send = _run(db, _ctx(), dry_status="dry_run_failed")
    assert outcomes[0]["outcome"] == bridge.OUTCOME_DRY_RUN_FAILED
    send.assert_not_awaited()


# ── claim дедупа: короткий до конечного исхода ────────────────────────────

_WINDOW = 6 * 3600


def _claim_ttls(fake_redis) -> list:
    return list(fake_redis.ttl.values())


def test_posted_card_holds_claim_for_full_window(db, bridge_on, fake_redis):
    _run(db, _ctx())
    assert _claim_ttls(fake_redis) == [_WINDOW]


def test_deterministic_dry_run_refusal_holds_claim_for_full_window(db, bridge_on, fake_redis):
    """apiserver отказал — откажет и на следующем батче: не долбим его."""
    for status in ("dry_run_failed", "guardrail_blocked"):
        fake_redis.store.clear()
        fake_redis.ttl.clear()
        outcomes, send = _run(db, _ctx(), dry_status=status)
        assert outcomes[0]["outcome"] == bridge.OUTCOME_DRY_RUN_FAILED
        assert _claim_ttls(fake_redis) == [_WINDOW]
        send.assert_not_awaited()


def test_transient_dry_run_error_keeps_only_short_claim(db, bridge_on, fake_redis):
    """Таймаут очереди executor / рестарт executor-а (`status: error`): до
    правки claim оставался на 6 ч, и алерт молчал всё окно."""
    first, send1 = _run(db, _ctx(fp="fp-a"), dry_status="error")
    assert first[0]["outcome"] == bridge.OUTCOME_DRY_RUN_ERROR
    send1.assert_not_awaited()
    assert _claim_ttls(fake_redis) == [settings.REMEDIATION_BRIDGE_PENDING_CLAIM_SECONDS]
    # Пока короткий claim жив — параллельный батч второй dry-run не запускает.
    second, _ = _run(db, _ctx(fp="fp-b"))
    assert second[0]["outcome"] == bridge.OUTCOME_DEDUPLICATED
    # Истёк — следующий батч предлагает снова.
    fake_redis.expire_short_claims(_WINDOW)
    third, send3 = _run(db, _ctx(fp="fp-c"))
    assert third[0]["outcome"] == bridge.OUTCOME_PROPOSED
    send3.assert_awaited_once()


def test_exception_after_claim_leaves_short_claim_and_no_orphan_rows(db, bridge_on, fake_redis):
    """Исключение после claim (Discord/БД): строки предложения убраны —
    иначе фолбэк-дедуп по БД глушил бы алерт, — claim истечёт коротким."""
    from app.database import IncidentRecord
    from app.remediation.models import RemediationDecision

    first, _ = _run(db, _ctx(fp="fp-a"), send=AsyncMock(side_effect=RuntimeError("discord")))
    assert first[0]["outcome"] == "error:RuntimeError"
    assert db.query(IncidentRecord).count() == 0
    assert db.query(RemediationDecision).count() == 0
    assert _claim_ttls(fake_redis) == [settings.REMEDIATION_BRIDGE_PENDING_CLAIM_SECONDS]
    fake_redis.expire_short_claims(_WINDOW)
    second, send2 = _run(db, _ctx(fp="fp-b"))
    assert second[0]["outcome"] == bridge.OUTCOME_PROPOSED
    send2.assert_awaited_once()


def test_cancelled_task_leaves_short_claim_and_no_orphan_rows(db, bridge_on, fake_redis):
    """soft_time_limit задачи отменяет корутину (BaseException, не Exception)."""
    import asyncio

    from app.database import IncidentRecord

    with pytest.raises(asyncio.CancelledError):
        _run(db, _ctx(), send=AsyncMock(side_effect=asyncio.CancelledError()))
    assert db.query(IncidentRecord).count() == 0
    assert _claim_ttls(fake_redis) == [settings.REMEDIATION_BRIDGE_PENDING_CLAIM_SECONDS]


def test_card_is_not_duplicated_when_bridge_card_commit_fails(db, bridge_on, fake_redis):
    """Карточка ушла, а запись bridge_card упала: claim уже на всё окно,
    строки предложения на месте — кнопки карточки рабочие."""
    from app.database import IncidentRecord

    real_commit = db.commit
    calls = {"n": 0}

    def _commit():
        calls["n"] += 1
        if calls["n"] == 2:        # 1 — запись предложения, 2 — bridge_card
            raise RuntimeError("db")
        return real_commit()

    with patch.object(db, "commit", _commit):
        outcomes, send = _run(db, _ctx())
    send.assert_awaited_once()
    assert outcomes[0]["outcome"] == "error:RuntimeError"
    assert _claim_ttls(fake_redis) == [_WINDOW]
    assert db.query(IncidentRecord).count() == 1


def test_proposal_stores_dedup_key_and_card_shows_expiry(db, bridge_on, fake_redis):
    from app.database import IncidentRecord

    _, send = _run(db, _ctx())
    record = db.query(IncidentRecord).one()
    assert bridge._DEDUP_PREFIX + record.analysis["dedup_key"] in fake_redis.store
    assert "Действует до <t:" in send.await_args.args[0]["embeds"][0]["description"]


def test_no_card_without_executor_flags(db, bridge_on, fake_redis, monkeypatch):
    monkeypatch.setattr(settings, "EXECUTOR_APPROVAL_ENABLED", False)
    outcomes, send = _run(db, _ctx())
    assert outcomes[0]["outcome"] == bridge.OUTCOME_EXECUTOR_DISABLED
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_flag_off_bridge_is_inert(db, monkeypatch):
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", False)
    collect = AsyncMock()
    with patch.object(bridge, "collect_facts", collect):
        assert await bridge.run_bridge(db, _ctx()) == []
        assert await bridge.run_bridge_for_incident(_incident()) == []
    collect.assert_not_awaited()
    assert bridge.wants_bridge({"alertname": "KubePodCrashLooping"}) is False


# ── API только ставит задачу: /store и /enrich-and-forward ───────────────

class _FakeAsyncRedis:
    def __init__(self) -> None:
        self.store: dict = {}
        self.ttl: dict = {}

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.store:
            return None
        self.store[key] = value
        self.ttl[key] = ex
        return True

    async def delete(self, key):
        self.store.pop(key, None)


def _am_alert(pod: str, fp: str, namespace: str = "squad-7-k5",
              alertname: str = "KubePodCrashLooping", severity: str = "warning") -> dict:
    return {
        "status": "firing",
        "labels": {"alertname": alertname, "namespace": namespace, "pod": pod,
                   "service": "town-service", "severity": severity},
        "annotations": {}, "startsAt": "2026-10-30T10:00:00Z", "fingerprint": fp,
    }


def _am_payload(alerts: list):
    from app.models.incident import AlertManagerWebhook
    return AlertManagerWebhook.model_validate({
        "version": "4", "receiver": "sre-ai-info", "status": "firing",
        "groupKey": "g", "alerts": alerts,
    })


@pytest.fixture
def dispatch(monkeypatch):
    """Постановка моста: async-Redis в памяти + перехват apply_async."""
    from app.remediation import bridge_dispatch
    r = _FakeAsyncRedis()
    queued: list = []
    monkeypatch.setattr(bridge_dispatch, "_redis", lambda: r)
    siblings: list = []

    def _queue(data, card_key, sibs=None):
        queued.append((data, card_key))
        siblings.append(sibs or [])
    monkeypatch.setattr(bridge_dispatch, "_apply_async", _queue)
    return SimpleNamespace(redis=r, queued=queued, siblings=siblings)


@pytest.fixture
def forbidden_in_api(monkeypatch):
    """Всё, что мост делает в воркере, в процессе API звать нельзя."""
    calls: list = []

    async def _k8s(*a, **k):
        calls.append("k8s_facts")

    async def _run_bridge(*a, **k):
        calls.append("run_bridge")
        return []

    monkeypatch.setattr("app.context.k8s_facts.K8sFacts.collect_snapshot", _k8s)
    monkeypatch.setattr(bridge, "run_bridge", _run_bridge)
    monkeypatch.setattr(bridge, "collect_facts",
                        AsyncMock(side_effect=lambda *a, **k: calls.append("collect_facts")))
    return calls


@pytest.mark.asyncio
async def test_store_enqueues_one_task_per_dedup_key(monkeypatch, dispatch, forbidden_in_api):
    from app.api import webhooks

    # 13 сквадов в crashloop ≈ батч из десятков алертов: 30 повторов одного
    # пода + один другой под → две задачи, а не 31.
    alerts = [_am_alert("town-service-6c6cd4df-8hx9c", f"fp-{i}") for i in range(30)]
    alerts.append(_am_alert("map-service-7d9f8b6c5-abcde", "fp-map"))
    enrich = AsyncMock()
    with patch("app.knowledge_graph.auto_populator.populate_from_incident", return_value={}), \
         patch("app.services.alert_enrichment.enrich_alert_async", enrich):
        monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", False)
        await webhooks.alertmanager_webhook_store_only(_am_payload(alerts), db=MagicMock())
        assert dispatch.queued == []
        monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
        await webhooks.alertmanager_webhook_store_only(_am_payload(alerts), db=MagicMock())
        assert len(dispatch.queued) == 2
        # Повтор батча в окне (AM group_interval) — новых задач нет.
        await webhooks.alertmanager_webhook_store_only(_am_payload(alerts), db=MagicMock())
    assert len(dispatch.queued) == 2
    pods = sorted(d["labels"]["pod"] for d, _ in dispatch.queued)
    assert pods == ["map-service-7d9f8b6c5-abcde", "town-service-6c6cd4df-8hx9c"]
    # Сериализованный Incident восстанавливается в воркере как есть.
    restored = Incident.model_validate(dispatch.queued[0][0])
    assert restored.namespace == "squad-7-k5"
    assert all(card is None for _, card in dispatch.queued)
    assert set(dispatch.redis.ttl.values()) == {600}
    enrich.assert_not_awaited()
    assert forbidden_in_api == []


@pytest.mark.asyncio
async def test_store_redis_down_enqueues_nothing(monkeypatch, dispatch, forbidden_in_api):
    from app.api import webhooks
    from app.remediation import bridge_dispatch

    class _Down:
        async def set(self, *a, **k):
            raise ConnectionError("redis down")

    monkeypatch.setattr(bridge_dispatch, "_redis", lambda: _Down())
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
    with patch("app.knowledge_graph.auto_populator.populate_from_incident", return_value={}):
        res = await webhooks.alertmanager_webhook_store_only(
            _am_payload([_am_alert("town-service-6c6cd4df-8hx9c", "fp-1")]), db=MagicMock(),
        )
    assert res["status"] == "stored"
    assert dispatch.queued == []


@pytest.mark.asyncio
async def test_enrich_and_forward_enqueues_after_card_with_card_key(
    monkeypatch, dispatch, forbidden_in_api,
):
    from app.api import webhooks
    from app.services.alert_dedup import Decision
    from app.services.discord_service import DiscordService, enriched_card_key

    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
    monkeypatch.setattr(settings, "DISCORD_ENRICH_ENABLED", True)
    order: list = []

    async def _enrich(db, inc):
        return EnrichedContext(incident=inc, service="town-service",
                               pod_name=inc.labels.get("pod"))

    async def _send(self, ctxs, env=None, resurfaced=False):
        order.append("card")
        # Карточка уходит без строки моста — её допишет задача.
        assert all("remediation_lines" not in c.extras for c in ctxs)
        _send.ctxs = ctxs
        return True

    def _queue(data, card_key, sibs=None):
        order.append("queued")
        dispatch.queued.append((data, card_key))

    from app.remediation import bridge_dispatch
    monkeypatch.setattr(bridge_dispatch, "_apply_async", _queue)
    monkeypatch.setattr(DiscordService, "send_enriched_alert", _send)
    alerts = [_am_alert("town-service-6c6cd4df-8hx9c", f"fp-{i}",
                        namespace="prod-island5", severity="critical") for i in range(30)]
    with patch("app.knowledge_graph.auto_populator.populate_from_incident", return_value={}), \
         patch("app.services.alert_enrichment.enrich_alert_async", side_effect=_enrich), \
         patch("app.services.alert_enrichment.prefetch_node_namespaces", AsyncMock()), \
         patch("app.services.alert_dedup.decide_send", AsyncMock(return_value=Decision.SEND)):
        res = await webhooks.alertmanager_webhook_enrich_and_forward(
            _am_payload(alerts), db=MagicMock(),
        )
    assert res["enriched_groups"] == 1
    assert order == ["card", "queued"]
    [(data, card_key)] = dispatch.queued
    assert card_key == enriched_card_key(_send.ctxs)
    assert data["namespace"] == "prod-island5"
    assert forbidden_in_api == []


@pytest.mark.asyncio
async def test_slow_k8s_facts_does_not_block_api_event_loop(monkeypatch, dispatch):
    """Регресс 31.10.2026: синхронный kubectl в мосте вешал event loop API.

    K8sFacts подменён медленной синхронной функцией (2 с). Хендлер обязан
    ответить быстрее 0,5 с, и loop не должен замирать и ПОСЛЕ ответа (до
    фикса мост шёл create_task-ом и блокировал loop уже после 202).
    """
    import asyncio
    import time as _time

    from app.api import webhooks

    async def _slow_snapshot(*a, **k):
        _time.sleep(2)  # sync, как subprocess kubectl / kube API без await

    async def _enrich(db, inc):
        return _ctx()

    monkeypatch.setattr("app.context.k8s_facts.K8sFacts.collect_snapshot", _slow_snapshot)
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
    gaps: list = []
    stop = asyncio.Event()

    async def _ticker():
        last = _time.monotonic()
        while not stop.is_set():
            await asyncio.sleep(0.02)
            now = _time.monotonic()
            gaps.append(now - last)
            last = now

    ticker = asyncio.create_task(_ticker())
    alerts = [_am_alert(f"town-service{i}-6c6cd4df-8hx9c", f"fp-{i}") for i in range(5)]
    with patch("app.knowledge_graph.auto_populator.populate_from_incident", return_value={}), \
         patch("app.services.alert_enrichment.enrich_alert_async", side_effect=_enrich), \
         patch("app.database.SessionLocal", MagicMock()):
        started = _time.monotonic()
        await webhooks.alertmanager_webhook_store_only(_am_payload(alerts), db=MagicMock())
        elapsed = _time.monotonic() - started
        await asyncio.sleep(0.3)
    stop.set()
    await ticker
    assert elapsed < 0.5
    assert max(gaps) < 0.5
    assert len(dispatch.queued) == 5


# ── строка «заблокирован policy» дописывается в отправленную карточку ────

class _CardClient:
    def __init__(self, embed: dict, calls: dict, **_):
        self.embed, self.calls = embed, calls

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url, headers=None):
        self.calls["get"] = url
        return SimpleNamespace(status_code=200, json=lambda: {"embeds": [self.embed]})

    def patch(self, url, headers=None, json=None):
        self.calls["patch"] = json
        return SimpleNamespace(status_code=200)


_LINE = f"playbook `{_PLAYBOOK}`: заблокирован policy (prod)"


def test_blocked_line_appended_to_sent_card(monkeypatch):
    from app.services.discord import dedup_store
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL",
                        "https://discord.com/api/webhooks/123/tok")
    monkeypatch.setattr(dedup_store, "get_fresh",
                        lambda key, ttl_sec, now=None: {"msg_id": "m-9"})
    cached: dict = {}
    monkeypatch.setattr(dedup_store, "update_embed",
                        lambda key, embed: cached.update({key: embed}))
    calls: dict = {}
    embed = {"title": "t", "fields": [{"name": "Namespaces", "value": "`prod-island5`"}]}
    assert bridge.annotate_enriched_card(
        "k-1", [_LINE], client_factory=lambda **kw: _CardClient(embed, calls, **kw),
    )
    assert calls["get"] == "https://discord.com/api/webhooks/123/tok/messages/m-9"
    fields = calls["patch"]["embeds"][0]["fields"]
    assert fields[-1] == {"name": "Remediation", "value": _LINE, "inline": False}
    assert cached["k-1"]["fields"][-1]["name"] == "Remediation"
    # Повторная задача той же карточки — строка не дублируется.
    calls.clear()
    embed2 = {"title": "t", "fields": fields}
    assert bridge.annotate_enriched_card(
        "k-1", [_LINE], client_factory=lambda **kw: _CardClient(embed2, calls, **kw),
    )
    assert "patch" not in calls


def test_card_without_message_id_is_not_annotated(monkeypatch):
    from app.services.discord import dedup_store
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL",
                        "https://discord.com/api/webhooks/123/tok")
    monkeypatch.setattr(dedup_store, "get_fresh", lambda key, ttl_sec, now=None: None)
    client = MagicMock()
    assert bridge.annotate_enriched_card("k-1", [_LINE], client_factory=client) is False
    client.assert_not_called()


def test_task_prod_block_does_not_annotate_card(db, bridge_on, fake_redis):
    annotate = MagicMock(return_value=True)
    with patch.object(bridge, "annotate_enriched_card", annotate):
        outcomes, send = _run(db, _ctx(namespace="prod-island5"), card_key="card-1")
    assert outcomes[0]["outcome"] == bridge.OUTCOME_BLOCKED
    send.assert_not_awaited()
    annotate.assert_not_called()


def test_task_block_without_card_key_only_logs(db, bridge_on, fake_redis):
    annotate = MagicMock()
    with patch.object(bridge, "annotate_enriched_card", annotate):
        outcomes, _ = _run(db, _ctx(namespace="prod-island5"))
    assert outcomes[0]["outcome"] == bridge.OUTCOME_BLOCKED
    annotate.assert_not_called()


@pytest.mark.asyncio
async def test_recurrence_patch_keeps_remediation_field(monkeypatch):
    """Повтор алерта PATCH-ит карточку свежим embed-ом — поле моста не теряется."""
    from app.services.discord import dedup_store
    from app.services.discord_service import DiscordService

    remediation = {"name": "Remediation", "value": _LINE, "inline": False}
    monkeypatch.setattr(dedup_store, "bump", lambda key, now=None: {
        "msg_id": "m-9", "count": 2, "first_ts": 1.0,
        "embed": {"title": "t", "fields": [{"name": "Namespaces", "value": "x"}, remediation]},
    })
    monkeypatch.setattr(dedup_store, "update_embed", lambda key, embed: None)
    sent: dict = {}

    async def _req(self, client, method, url, **kw):
        sent["json"] = kw.get("json")
        return SimpleNamespace(status_code=200, text="")

    monkeypatch.setattr(DiscordService, "_request_with_ratelimit", _req)
    await DiscordService()._patch_enriched_recurrence(
        url="https://discord.com/api/webhooks/123/tok",
        embed={"title": "t", "fields": [{"name": "Namespaces", "value": "x"}]},
        key="k-1", ttl_sec=1800, now=2.0,
    )
    assert remediation in sent["json"]["embeds"][0]["fields"]


# ── клик по карточке моста ────────────────────────────────────────────────

def _click(custom_id: str, user_id: str) -> dict:
    return {
        "type": 3,
        "data": {"custom_id": custom_id},
        "member": {"user": {"id": user_id, "username": f"user-{user_id}"}},
        "token": "tok",
        "message": {"id": "m-1", "channel_id": "c-1",
                    "embeds": [{"title": "x", "footer": {"text": "incident/x"}}]},
        "channel_id": "c-1",
    }


async def _press(custom_id: str, user_id: str, approvals_db):
    from app.api import discord_interactions as di
    audit: list = []
    dispatched: list = []
    request = MagicMock()
    request.body = AsyncMock(return_value=json.dumps(_click(custom_id, user_id)).encode())
    with patch.object(di, "_verify_signature", return_value=True), \
         patch.object(di, "SessionLocal", approvals_db), \
         patch.object(di.settings, "DISCORD_PUBLIC_KEY", "deadbeef"), \
         patch.object(di.settings, "EXECUTOR_ENABLED", True), \
         patch.object(di.settings, "EXECUTOR_APPROVAL_ENABLED", True), \
         patch.object(di.settings, "EXECUTOR_DISPATCH", "queue"), \
         patch.object(di.settings, "DISCORD_APPROVERS_USER_IDS", "owner-1"), \
         patch.object(di.audit_service, "log_event",
                      side_effect=lambda et, d: audit.append((et, d))), \
         patch("app.workers.executor_tasks.dispatch_apply",
               side_effect=lambda *a, **k: dispatched.append(a)), \
         patch("app.services.executor_apply.apply_intent") as apply_intent, \
         patch.object(di, "_spawn_background_task",
                      side_effect=lambda coro, **_: coro.close()):
        resp = await di.discord_interactions(
            request, x_signature_ed25519="00" * 64, x_signature_timestamp="0",
        )
    return resp, audit, dispatched, apply_intent


@pytest.fixture
def approvals_db():
    from app.database import Base
    from app.knowledge_graph import schema  # noqa: F401
    # Обработчик кнопок уводит sync-сессии в threadpool: in-memory SQLite
    # должен быть один на все нити (StaticPool), иначе у нити своя пустая БД.
    engine = create_engine("sqlite:///:memory:", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
    engine.dispose()


def _card_ids(db) -> tuple:
    ctx = _ctx()
    [p] = bridge.plan_proposals(ctx, _facts(ctx), db)
    from app.services.intent_signature import compute_signature
    payload = bridge.build_card(p, incident_id="rb-abc-1", signature=compute_signature(p.intent),
                                alertname="KubePodCrashLooping")
    buttons = payload["components"][0]["components"]
    return buttons[0]["custom_id"], buttons[1]["custom_id"]


@pytest.mark.asyncio
async def test_foreign_click_is_denied_and_audited(db, approvals_db):
    approve_id, _ = _card_ids(db)
    resp, audit, dispatched, apply_intent = await _press(approve_id, "stranger-9", approvals_db)
    assert "not authorized" in resp["data"]["content"]
    assert resp["data"]["flags"] == 64
    assert [e for e, _ in audit] == ["DISCORD_APPROVAL_DENIED_UNAUTHORIZED"]
    assert audit[0][1]["incident_id"] == "rb-abc-1"
    assert dispatched == []
    apply_intent.assert_not_called()
    from app.knowledge_graph.schema import ActionApproval
    with approvals_db() as s:
        assert s.query(ActionApproval).count() == 0


@pytest.mark.asyncio
async def test_owner_click_dispatches_executor(db, approvals_db):
    approve_id, _ = _card_ids(db)
    _, incident_id, sig = approve_id.split(":", 2)
    resp, audit, dispatched, _ = await _press(approve_id, "owner-1", approvals_db)
    assert "Executor launched" in resp["data"]["content"]
    # applied_by — Discord user id, не username (унификация с apply_confirm).
    assert dispatched == [(incident_id, "owner-1", sig)]
    assert "INCIDENT_ACTION_APPROVED" in [e for e, _ in audit]


# ── verify → карточка ─────────────────────────────────────────────────────

def test_verify_outcome_appended_to_card(monkeypatch):
    monkeypatch.setattr(settings, "DISCORD_BOT_TOKEN", "bot-token")
    calls: dict = {}

    class _Client:
        def __init__(self, **_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None):
            calls["get"] = url
            return SimpleNamespace(status_code=200, json=lambda: {"embeds": [{
                "title": "t", "fields": [{"name": "Команда", "value": "x"}],
                "footer": {"text": "incident/x · ✅ Approved by @owner"},
            }]})

        def patch(self, url, headers=None, json=None):
            calls["patch"] = json
            return SimpleNamespace(status_code=200)

    analysis = {"source": bridge.BRIDGE_SOURCE,
                "bridge_card": {"id": "m-1", "channel_id": "c-1"}}
    assert bridge.annotate_verify_outcome(analysis, "verified", client_factory=_Client)
    assert calls["get"].endswith("/channels/c-1/messages/m-1")
    embed = calls["patch"]["embeds"][0]
    assert embed["footer"]["text"].endswith("Approved by @owner")
    assert embed["fields"][-1] == {"name": "Verify", "value": "✅ verified", "inline": False}
    # Не карточка моста — ничего не трогаем.
    assert bridge.annotate_verify_outcome({"bridge_card": {"id": "m"}}, "failed",
                                          client_factory=_Client) is False


# ── resolved-карточки ─────────────────────────────────────────────────────

@pytest.mark.parametrize("duration,threshold,expected", [
    (3, 30, False),
    (29, 30, False),
    (30, 30, True),
    (95, 30, True),
    (None, 30, True),   # длительность неизвестна — постим
    (3, 0, True),       # 0 — фильтр выключен (поведение 1.0.29)
])
def test_resolved_notice_policy(monkeypatch, duration, threshold, expected):
    from app.services.discord.service import resolved_notice_wanted
    monkeypatch.setattr(settings, "DISCORD_RESOLVED_NOTICE_MIN_MINUTES", threshold)
    assert resolved_notice_wanted(duration) is expected


@pytest.mark.asyncio
async def test_short_resolved_episode_not_posted(monkeypatch):
    from app.services.discord_service import DiscordService
    monkeypatch.setattr(settings, "DISCORD_DRY_RUN", False)
    monkeypatch.setattr(settings, "DISCORD_WEBHOOK_URL", "https://example.com/wh")
    monkeypatch.setattr(settings, "DISCORD_RESOLVED_NOTICE_MIN_MINUTES", 30)
    post = AsyncMock(return_value=True)
    with patch.object(DiscordService, "_post_enriched_raw", post):
        short = await DiscordService().send_resolved_notice(
            alertname="KubePodCrashLooping", namespace="prod-island5", duration_min=4)
        long_ = await DiscordService().send_resolved_notice(
            alertname="KubePodCrashLooping", namespace="prod-island5", duration_min=45)
    assert short is False
    assert long_ is True
    post.assert_awaited_once()
    assert "длился 45м" in post.await_args.args[1]["embeds"][0]["description"]


# ── scale-out по CPUThrottlingHigh ─────────────────────────────────────────

_SCALE = "scale_out_cpu_throttled_deployment"


def _cpu_ctx(namespace: str = "squad-7-k5") -> EnrichedContext:
    inc = Incident(
        incident_id="fp-cpu-1", severity="info", status="firing",
        summary="CPU throttling",
        description="35% throttling of CPU for container town-service.",
        namespace=namespace,
        labels={"alertname": "CPUThrottlingHigh", "namespace": namespace,
                "pod": "town-service-6c6cd4df-8hx9c", "container": "town-service"},
        annotations={}, starts_at="2026-10-30T10:00:00Z",
    )
    return EnrichedContext(
        incident=inc, service="town-service", pod_name="town-service-6c6cd4df-8hx9c",
        rule_facts=[Fact(kind="recent_deploy", observed=False, confidence=0.9)],
    )


def _healthy_snap(unhealthy=None, error=None):
    return SimpleNamespace(text="Unhealthy pods: none", container_terminated={},
                           pod_events=[], error=error,
                           unhealthy_pods=[] if unhealthy is None else unhealthy)


def _cpu_facts(ctx, snap) -> FactStore:
    store = FactStore(list(ctx.rule_facts))
    store.extend(bridge.pod_state_facts(ctx, snap))
    return store


def test_cpu_throttling_with_healthy_pod_matches_scale_out():
    """До 01.11.2026 не матчился никогда: resource_pressure не было, crashloop
    без события оставался «не знаем»."""
    ctx = _cpu_ctx()
    names = [pb.name for pb in match_playbooks(
        alertname="CPUThrottlingHigh", classification=None,
        facts=_cpu_facts(ctx, _healthy_snap()))]
    assert names == [_SCALE]


@pytest.mark.parametrize("snap", [
    None,                                                   # снимка нет
    _healthy_snap(error="ApiException"),                    # снимок упал
    _healthy_snap(unhealthy=["town-service-6c6cd4df-8hx9c"]),  # под нездоров
])
def test_scale_out_needs_proven_healthy_pod(snap):
    ctx = _cpu_ctx()
    assert match_playbooks(alertname="CPUThrottlingHigh", classification=None,
                           facts=_cpu_facts(ctx, snap)) == []


def test_crashloop_alert_gets_no_absent_crashloop_fact():
    """Своё «absent» не перебивает crashloop из графа у KubePodCrashLooping."""
    ctx = _ctx()
    facts = bridge.pod_state_facts(ctx, _healthy_snap())
    assert not [f for f in facts if f.kind == "crashloop"]


def test_scale_out_plan_adds_one_replica(db, monkeypatch):
    monkeypatch.setattr(bridge, "_probe_current_replicas", lambda intent: 2)
    ctx = _cpu_ctx()
    [p] = bridge.plan_proposals(ctx, _cpu_facts(ctx, _healthy_snap()), db)
    assert p.playbook == _SCALE and p.mode == "approve" and p.tier == "squad"
    assert p.intent.action.value == "scale_deployment"
    assert p.intent.params["replicas"] == 3
    assert p.intent.params["current_replicas"] == 2
    assert "--replicas=3" in p.command_preview and "--current-replicas=2" in p.command_preview


@pytest.mark.parametrize("live", [None, 0])
def test_scale_out_without_live_replicas_proposes_nothing(db, monkeypatch, live):
    monkeypatch.setattr(bridge, "_probe_current_replicas", lambda intent: live)
    ctx = _cpu_ctx()
    assert bridge.plan_proposals(ctx, _cpu_facts(ctx, _healthy_snap()), db) == []


def test_scale_out_in_prod_is_blocked(db, monkeypatch):
    monkeypatch.setattr(bridge, "_probe_current_replicas", lambda intent: 4)
    ctx = _cpu_ctx(namespace="prod-island5")
    [p] = bridge.plan_proposals(ctx, _cpu_facts(ctx, _healthy_snap()), db)
    assert p.mode == "block"


# ── отсев в API до постановки (декабрь 2026: ~197 тыс. холостых задач/нед.) ──

@pytest.mark.parametrize("labels,kinds_none,name", [
    ({"pod": "town-service-6c6cd4df-8hx9c"}, True, "town-service"),
    ({"pod": "town-db-postgresql-0"}, False, "town-db-postgresql"),
    ({"pod": "db-backup-29431200-x7k2p"}, False, "db-backup-29431200-x7k2p"),
    ({"statefulset": "nats"}, False, "nats"),
    ({"deployment": "town-service", "pod": "whatever-0"}, False, "town-service"),
    ({}, True, None),
])
def test_labels_workload_hint(labels, kinds_none, name):
    kinds, got = bridge.labels_workload_hint(labels)
    assert (kinds is None) is kinds_none
    assert got == name
    if labels.get("deployment"):
        assert kinds == frozenset({"Deployment"})
    elif kinds is not None:
        assert "Deployment" not in kinds


@pytest.mark.parametrize("labels,reason", [
    # Под StatefulSet-а/CronJob-а под playbook только для Deployment — отсев.
    ({"alertname": "CPUThrottlingHigh", "pod": "town-db-postgresql-0"}, "target_kind"),
    ({"alertname": "CPUThrottlingHigh", "pod": "db-backup-29431200-x7k2p"}, "target_kind"),
    # Под Deployment-а — ставим: остальное решит воркер.
    ({"alertname": "CPUThrottlingHigh", "pod": "town-service-6c6cd4df-8hx9c"}, None),
    # Вид неизвестен по лейблам (нет пода) — ставим.
    ({"alertname": "CPUThrottlingHigh"}, None),
    # Нет playbook-а с таким alertname — не наше дело (это решает wants_bridge).
    ({"alertname": "SomethingElse", "pod": "x-0"}, None),
])
def test_api_prefilter_reason(monkeypatch, labels, reason):
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_API_PREFILTER_ENABLED", True)
    assert bridge.api_prefilter_reason(labels) == reason


def test_api_prefilter_disabled_by_flag(monkeypatch):
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_API_PREFILTER_ENABLED", False)
    assert bridge.api_prefilter_reason(
        {"alertname": "CPUThrottlingHigh", "pod": "town-db-postgresql-0"}) is None


@pytest.mark.asyncio
async def test_enqueue_drops_sts_pods_and_collapses_one_deployment(monkeypatch, dispatch):
    """Пачка CPUThrottlingHigh: 16 подов одного Deployment-а → одна задача,
    поды StatefulSet-а и CronJob-а → ни одной. Ни БД, ни kubectl в API."""
    from app.models.incident import Incident
    from app.remediation import bridge_dispatch

    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_ENABLED", True)
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_API_PREFILTER_ENABLED", True)
    monkeypatch.setattr(settings, "REMEDIATION_BRIDGE_NAMESPACES", "")

    def _inc(pod: str, i: int) -> Incident:
        return Incident(
            incident_id=f"fp-{pod}-{i}", severity="warning", summary="t",
            starts_at="2026-12-17T10:00:00Z", namespace="squad-7-shared", status="firing",
            labels={"alertname": "CPUThrottlingHigh", "namespace": "squad-7-shared",
                    "pod": pod},
        )

    pods = [f"town-service-6c6cd4df-{h}" for h in
            ("8hx9c", "8hx9d", "8hx9f", "8hx9g", "8hx9h", "8hx9j", "8hx9k", "8hx9l",
             "8hx9m", "8hx9n", "8hx9p", "8hx9q", "8hx9r", "8hx9s", "8hx9t", "8hx9v")]
    pods += ["town-db-postgresql-0", "town-db-postgresql-1", "db-backup-29431200-x7k2p"]
    with patch("app.database.SessionLocal", side_effect=AssertionError("БД в API")):
        n = await bridge_dispatch.enqueue_bridge([_inc(p, i) for i, p in enumerate(pods)])
    assert n == 1
    assert len(dispatch.queued) == 1
    assert dispatch.queued[0][0]["labels"]["pod"].startswith("town-service-")
    # Остальные поды нагрузки не потеряны: едут запасными целями.
    sib_pods = [s["labels"]["pod"] for s in dispatch.siblings[0]]
    assert len(sib_pods) == bridge_dispatch.MAX_SIBLINGS
    assert all(p.startswith("town-service-") for p in sib_pods)
    assert dispatch.queued[0][0]["labels"]["pod"] not in sib_pods


def test_bridge_task_tries_sibling_pods_until_decision(monkeypatch):
    """Под-первый без подходящих доказательств (playbook не прошёл
    preconditions) — задача пробует следующий под той же нагрузки."""
    from app.workers import tasks as worker_tasks

    seen: list = []

    async def _run(incident, *, card_key=None):
        seen.append(incident.labels["pod"])
        return [{"playbook": "pb", "outcome": "proposed"}] if incident.labels["pod"] == "p2" else []

    monkeypatch.setattr(bridge, "run_bridge_for_incident", _run)

    def _data(pod: str) -> dict:
        return {
            "incident_id": f"fp-{pod}", "severity": "warning", "summary": "t",
            "starts_at": "2026-12-17T10:00:00Z", "namespace": "squad-7-shared",
            "status": "firing",
            "labels": {"alertname": "KubePodCrashLooping", "pod": pod},
        }

    out = worker_tasks.remediation_bridge_task.run(
        _data("p1"), card_key=None, siblings=[_data("p2"), _data("p3")])
    assert seen == ["p1", "p2"]
    assert out == [{"playbook": "pb", "outcome": "proposed"}]
    seen.clear()
    assert worker_tasks.remediation_bridge_task.run(_data("p1")) == []
    assert seen == ["p1"]


# ── Forbidden в dry-run моста и идемпотентная запись решения ─────────────

def test_dry_run_forbidden_is_no_permission_with_short_claim(db, bridge_on, fake_redis):
    """Стенд без RoleBinding: исход no_permission, карточки нет, claim
    короткий — после выдачи прав следующий повтор даст карточку."""
    outcomes, send = _run(db, _ctx(), dry_status=bridge.OUTCOME_NO_PERMISSION)
    assert outcomes[0]["outcome"] == bridge.OUTCOME_NO_PERMISSION
    send.assert_not_awaited()
    assert _claim_ttls(fake_redis) == [settings.REMEDIATION_BRIDGE_PENDING_CLAIM_SECONDS]


def test_dry_run_maps_forbidden_stderr():
    from app.core.execution_dsl import ActionType, ExecutionIntent

    intent = ExecutionIntent(action=ActionType.RESTART_DEPLOYMENT, resource_type="deployment",
                             resource_name="town-service", namespace="squad-7-k5",
                             params={}, risk="low")
    res = {"success": False, "exit_code": 1,
           "stderr": 'Error from server (Forbidden): deployments.apps "town-service" is forbidden'}
    with patch("app.workers.executor_tasks.queue_dispatch_enabled", return_value=True), \
         patch("app.workers.executor_tasks.run_dry_run_via_queue", return_value=res):
        assert bridge._dry_run(intent)["status"] == bridge.OUTCOME_NO_PERMISSION


def test_record_decision_repeat_is_on_conflict_noop(db):
    """Повтор block-решения: ни исключения, ни второй строки (раньше —
    IntegrityError в SAVEPOINT-е и ERROR в логе Postgres на каждый повтор)."""
    from app.remediation.models import RemediationDecision

    proposal = SimpleNamespace(
        target_ref={"kind": "Deployment"}, classification=None, playbook=_PLAYBOOK,
        mode="block", command_preview="scale", )
    for _ in range(3):
        bridge._record_decision(db, incident_id="fp-1", fingerprint="fp-1",
                                proposal=proposal, idempotency_key="bridge-block:x",
                                reasons=[])
        db.commit()
    assert db.query(RemediationDecision).count() == 1
