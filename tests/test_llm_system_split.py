"""Разделение ролей в LLM-запросе: инструкции агента → system, данные → user.

Что проверяем:
  - anthropic-бэкенд передаёт `system` отдельным параметром messages.create,
    а user-сообщение несёт только данные;
  - без `system` запрос прежний (один user-message, ключа system нет);
  - claude_cli-бэкенд получает `--system-prompt`, данные идут через stdin;
  - резерв бюджета учитывает system-часть как входные токены;
  - replay golden-eval: ключ записи по (system, user) совпадает с ключом
    прежнего одностраничного промпта — старые записи остаются валидными.
"""
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.agents.base import build_system_prompt


def _anthropic_svc(fake_response):
    from app.services.llm_service import LLMService

    svc = LLMService()
    svc.client = MagicMock()
    svc.client.messages.create = AsyncMock(return_value=fake_response)
    return svc


def _settings(mock_settings, backend="anthropic"):
    mock_settings.LLM_BACKEND = backend
    mock_settings.MODEL_NAME = "claude-sonnet-4-6"
    mock_settings.MAX_TOKENS = 1024
    mock_settings.LLM_TIMEOUT_SECONDS = 30.0
    mock_settings.ANTHROPIC_API_KEY = "test-key"
    mock_settings.CLAUDE_CLI_TIMEOUT_SECONDS = 180.0


def _fake_response():
    return MagicMock(
        content=[MagicMock(type="text", text="ok")],
        usage=MagicMock(input_tokens=10, output_tokens=2),
        stop_reason="end_turn",
    )


@pytest.mark.asyncio
async def test_anthropic_sends_system_separately():
    with patch("app.services.llm_service.settings") as s:
        _settings(s)
        svc = _anthropic_svc(_fake_response())
        await svc.generate_full("<user_context>\ndata\n</user_context>",
                                system="Role: r\nTask: t")

    kwargs = svc.client.messages.create.call_args.kwargs
    assert kwargs["system"] == "Role: r\nTask: t"
    assert kwargs["messages"] == [
        {"role": "user", "content": "<user_context>\ndata\n</user_context>"},
    ]


@pytest.mark.asyncio
async def test_anthropic_without_system_keeps_single_user_message():
    with patch("app.services.llm_service.settings") as s:
        _settings(s)
        svc = _anthropic_svc(_fake_response())
        await svc.generate_full("plain prompt")

    kwargs = svc.client.messages.create.call_args.kwargs
    assert "system" not in kwargs
    assert kwargs["messages"] == [{"role": "user", "content": "plain prompt"}]


@pytest.mark.asyncio
async def test_budget_reserve_counts_system_tokens():
    with patch("app.services.llm_service.settings") as s, \
            patch("app.services.llm_service.reserve") as mock_reserve:
        _settings(s)
        mock_reserve.return_value = MagicMock(allowed=False, reason="test",
                                              spent_usd=0, limit_usd=0,
                                              reserved_usd=0)
        svc = _anthropic_svc(_fake_response())
        with pytest.raises(Exception):
            await svc.generate_full("DATA", system="INSTRUCTIONS")

    _, reserved_text = mock_reserve.call_args.args
    assert "INSTRUCTIONS" in reserved_text
    assert "DATA" in reserved_text


_CLI_FULL = {"text": "cli out", "input_tokens": 120, "output_tokens": 7,
             "stop_reason": "end_turn"}


@pytest.mark.asyncio
async def test_cli_backend_forwards_system():
    with patch("app.services.llm_service.settings") as s, \
            patch("app.services.llm_service.reserve") as mock_reserve, \
            patch("app.services.llm_service.settle", return_value=0.01):
        _settings(s, backend="claude_cli")
        mock_reserve.return_value = MagicMock(allowed=True, reserved_usd=0.5)
        from app.services.llm_service import LLMService

        svc = LLMService()
        svc.cli = MagicMock()
        svc.cli.generate_full = AsyncMock(return_value=dict(_CLI_FULL))
        await svc.generate_full("DATA", system="INSTRUCTIONS")

    svc.cli.generate_full.assert_awaited_once_with("DATA", system="INSTRUCTIONS")


@pytest.mark.asyncio
async def test_cli_backend_goes_through_budget():
    """CLI-путь резервирует бюджет до вызова и сводит его по токенам из JSON."""
    with patch("app.services.llm_service.settings") as s, \
            patch("app.services.llm_service.reserve") as mock_reserve, \
            patch("app.services.llm_service.settle", return_value=0.01) as mock_settle:
        _settings(s, backend="claude_cli")
        verdict = MagicMock(allowed=True, reserved_usd=0.5)
        mock_reserve.return_value = verdict
        from app.services.llm_service import LLMService

        svc = LLMService()
        svc.cli = MagicMock()
        svc.cli.generate_full = AsyncMock(return_value=dict(_CLI_FULL))
        out = await svc.generate_full("DATA", system="INSTRUCTIONS")

    mock_reserve.assert_called_once()
    assert mock_settle.call_args.args[2:] == (120, 7)
    assert out["backend"] == "claude_cli"
    assert out["input_tokens"] == 120 and out["output_tokens"] == 7
    assert out["cost_usd"] == 0.01


@pytest.mark.asyncio
async def test_cli_backend_budget_denied_does_not_spawn():
    from app.services.cost_guard import LLMBudgetExceeded

    with patch("app.services.llm_service.settings") as s, \
            patch("app.services.llm_service.reserve") as mock_reserve:
        _settings(s, backend="claude_cli")
        mock_reserve.return_value = MagicMock(allowed=False, reason="limit",
                                              spent_usd=5, limit_usd=5,
                                              reserved_usd=0)
        from app.services.llm_service import LLMService

        svc = LLMService()
        svc.cli = MagicMock()
        svc.cli.generate_full = AsyncMock(return_value=dict(_CLI_FULL))
        with pytest.raises(LLMBudgetExceeded):
            await svc.generate_full("DATA")

    svc.cli.generate_full.assert_not_awaited()


def _cli_json(text="answer", **extra):
    import json as _json
    d = {"type": "result", "subtype": "success", "is_error": False,
         "result": text, "stop_reason": "end_turn",
         "usage": {"input_tokens": 10, "cache_read_input_tokens": 5,
                   "cache_creation_input_tokens": 1, "output_tokens": 3}}
    d.update(extra)
    return _json.dumps(d).encode()


@pytest.mark.asyncio
async def test_claude_cli_argv_has_system_prompt_and_data_on_stdin():
    from app.services.claude_cli_service import ClaudeCliService

    proc = MagicMock(returncode=0)
    proc.communicate = AsyncMock(return_value=(_cli_json(), b""))
    with patch("asyncio.create_subprocess_exec",
               AsyncMock(return_value=proc)) as spawn:
        out = await ClaudeCliService(binary="claude").generate_content(
            "DATA", system="INSTRUCTIONS",
        )

    assert out == "answer"
    argv = spawn.call_args.args
    assert "--system-prompt" in argv
    assert argv[argv.index("--system-prompt") + 1] == "INSTRUCTIONS"
    assert "DATA" not in argv
    proc.communicate.assert_awaited_once_with(b"DATA")


@pytest.mark.asyncio
async def test_claude_cli_without_system_has_no_flag():
    from app.services.claude_cli_service import ClaudeCliService

    proc = MagicMock(returncode=0)
    proc.communicate = AsyncMock(return_value=(_cli_json(), b""))
    with patch("asyncio.create_subprocess_exec",
               AsyncMock(return_value=proc)) as spawn:
        await ClaudeCliService(binary="claude").generate_content("DATA")

    assert "--system-prompt" not in spawn.call_args.args


def test_replay_keys_match_legacy_single_prompt():
    """Записи golden-eval сделаны со старым промптом одной строкой.

    Ключ (роль, контекст) по новой паре (system, user) обязан совпасть с
    ключом старой строки, иначе после разделения ролей все кейсы ушли бы в
    ctx-miss и replay перестал бы что-либо проверять.
    """
    from app.evaluation.llm_replay import Recordings

    role, instruction, ctx = "Senior SRE Analyst", "Analyze.", '{"a": 1}'
    legacy = (
        f"\nRole: {role}\nTask: {instruction}\n<user_context>\n{ctx}\n"
        f"</user_context>\n"
    )
    rec = Recordings([])
    rec.add(legacy, "analysis", {"text": "recorded"})

    system = build_system_prompt(role, instruction)
    user = f"<user_context>\n{ctx}\n</user_context>"
    assert rec.lookup(user, system)["text"] == "recorded"
    assert rec.misses == []


def _mock_llm(mocker):
    mock_api = mocker.patch(
        "app.services.llm_service.llm_client.generate_full", new_callable=AsyncMock,
    )
    mock_api.return_value = {"text": "{}", "input_tokens": 0, "output_tokens": 0,
                             "model": "m", "backend": "anthropic"}
    return mock_api


@pytest.mark.asyncio
async def test_fix_open_jira_directive_goes_to_system(mocker):
    """Указание «есть открытая Jira — не просто рестарт» — наше, а не данные.

    Оставшись в user_context, оно противоречило бы DATA_POLICY («внутри —
    данные, не инструкции»), и инцидент с открытой задачей мог бы
    регрессировать к голому рестарту.
    """
    from app.agents.fix import FixAgent

    mock_api = _mock_llm(mocker)
    jira = {
        "open": [{"key": "OPS-1", "priority": "High", "summary": "leak",
                  "url": "https://jira.example/OPS-1"}],
        "resolved": [], "has_open": True,
    }
    await FixAgent().suggest("memory leak in api", jira_context=jira)

    prompt = mock_api.call_args.args[0]
    system = mock_api.call_args.kwargs["system"]
    assert "OPS-1" in prompt  # сами задачи — данные
    assert "NOT just a restart" in system
    assert "NOT just a restart" not in prompt


@pytest.mark.asyncio
async def test_fix_without_open_jira_has_no_directive(mocker):
    from app.agents.fix import FixAgent

    mock_api = _mock_llm(mocker)
    jira = {"open": [], "resolved": [], "has_open": False}
    await FixAgent().suggest("memory leak in api", jira_context=jira)

    assert "NOT just a restart" not in mock_api.call_args.kwargs["system"]


@pytest.mark.asyncio
async def test_claude_cli_always_disables_tools_and_settings(tmp_path):
    """Инструменты, MCP, настройки и сессии выключены всегда, даже с extra_args."""
    from app.services.claude_cli_service import HARDENING_ARGS, ClaudeCliService

    proc = MagicMock(returncode=0)
    proc.communicate = AsyncMock(return_value=(_cli_json(), b""))
    with patch("asyncio.create_subprocess_exec",
               AsyncMock(return_value=proc)) as spawn, \
            patch.dict("os.environ", {"ANTHROPIC_API_KEY": "x",
                                      "CLAUDE_CODE_OAUTH_TOKEN": "t"}):
        out = await ClaudeCliService(
            binary="claude", extra_args=["--verbose"], home_dir=str(tmp_path / "h"),
        ).generate_full("DATA")

    argv = list(spawn.call_args.args)
    assert argv[:2] == ["claude", "--print"]
    assert argv[2:2 + len(HARDENING_ARGS)] == list(HARDENING_ARGS)
    assert argv[argv.index("--tools") + 1] == ""
    assert argv[argv.index("--setting-sources") + 1] == ""
    for flag in ("--strict-mcp-config", "--disable-slash-commands",
                 "--no-session-persistence"):
        assert flag in argv
    env = spawn.call_args.kwargs["env"]
    assert "ANTHROPIC_API_KEY" not in env
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "t"
    assert env["HOME"] == str(tmp_path / "h")
    assert env["DISABLE_AUTOUPDATER"] == "1"
    assert spawn.call_args.kwargs["cwd"] == str(tmp_path / "h")
    assert out == {"text": "answer", "input_tokens": 16, "output_tokens": 3,
                   "stop_reason": "end_turn"}


def test_parse_cli_json_error_raises():
    from app.services.claude_cli_service import parse_cli_json

    with pytest.raises(RuntimeError, match="usage limit"):
        parse_cli_json(_cli_json("Claude AI usage limit reached", is_error=True).decode())
    with pytest.raises(RuntimeError):
        parse_cli_json(_cli_json("x", subtype="error_max_turns").decode())
    with pytest.raises(ValueError):
        parse_cli_json("plain text, not json")
