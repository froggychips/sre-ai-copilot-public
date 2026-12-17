"""Claude Code CLI как backend для LLM-вызовов.

Subprocess-обёртка вокруг `claude --print <prompt>` в headless-режиме —
позволяет гонять полный pipeline без Anthropic API key, опираясь на
авторизацию CLI пользователя. Используется в локальной разработке /
PoC, а с токеном подписки (CLAUDE_CODE_OAUTH_TOKEN) — и в кластере:
бинарник ставится в образ (см. Dockerfile). Один CLI-spawn ≈ 1–3 секунды
overhead к LLM-латенси.

Тот же паттерн, что в `external/mcp/discord-bot/src/agent_runner.py` —
там Claude Code CLI запускается с подключёнными MCP-серверами.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import tempfile
import time
from typing import Any, Optional

logger = logging.getLogger(__name__)


# Флаги, которые CLI получает ВСЕГДА, независимо от extra_args.
#
# Claude Code по умолчанию — агент с инструментами (Bash, чтение и запись
# файлов, веб). В поде worker-а у процесса есть токен SA с правами на кластер,
# а в промпт попадают тексты алертов и логов, то есть данные, которые может
# писать кто угодно (prompt injection). Поэтому CLI здесь — только модель:
#   --tools ""                 ни одного встроенного инструмента;
#   --strict-mcp-config        MCP-серверы только из --mcp-config (его нет);
#   --setting-sources ""       не читать ~/.claude, проектные и локальные
#                              settings (хуки, разрешения, плагины);
#   --disable-slash-commands   ни skills, ни команд;
#   --no-session-persistence   не писать сессии на диск;
#   --output-format json       токены и stop_reason для бюджета и метрик.
HARDENING_ARGS: tuple[str, ...] = (
    "--tools", "",
    "--strict-mcp-config",
    "--setting-sources", "",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--output-format", "json",
)

# Переменные окружения CLI: без автообновления и фонового трафика. Образ
# закрепляет версию бинарника, самообновление в read-only ФС всё равно бы
# упало, а телеметрия из прод-пода не нужна.
_CHILD_ENV_OVERRIDES = {
    "DISABLE_AUTOUPDATER": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}


class ClaudeCliService:
    """Async wrapper around `claude --print`.

    Поведение совместимо с LLMService: generate_content(prompt, system) → str,
    generate_full(...) → dict с текстом и токенами.

    Авторизация — переменная CLAUDE_CODE_OAUTH_TOKEN (токен подписки из
    `claude setup-token`) или локальный логин CLI. ANTHROPIC_API_KEY из
    окружения дочернего процесса убирается (см. ниже).
    """

    def __init__(
        self,
        binary: Optional[str] = None,
        timeout_seconds: float = 180.0,
        model: Optional[str] = None,
        extra_args: Optional[list[str]] = None,
        home_dir: Optional[str] = None,
    ):
        self.binary = binary or shutil.which("claude") or "claude"
        self.timeout = timeout_seconds
        self.model = model
        self.extra_args = list(extra_args or [])
        # Корневая ФС подов read-only, а CLI пишет ~/.claude.json и ~/.claude/.
        # Отдельный пустой каталог в /tmp (emptyDir) служит и HOME, и рабочим
        # каталогом: CLI не подхватит CLAUDE.md и настройки из /app.
        self.home_dir = home_dir or os.environ.get(
            "CLAUDE_CLI_HOME", os.path.join(tempfile.gettempdir(), "claude-cli-home"),
        )

    def _argv(self, system: Optional[str]) -> list[str]:
        cmd = [self.binary, "--print", *HARDENING_ARGS]
        if self.model:
            cmd += ["--model", self.model]
        if system:
            # `--system-prompt`, а не `--append-system-prompt`: второй
            # дописывает наши инструкции к системному промпту самого Claude
            # Code (агент-кодер с инструментами), и CLI-бэкенд отвечал бы не
            # той моделью поведения, что anthropic-бэкенд с тем же `system`.
            # Через argv, а не stdin: stdin занят данными инцидента, а
            # инструкции агентов — константы в пару килобайт, лимит argv им
            # не грозит.
            cmd += ["--system-prompt", system]
        cmd += self.extra_args
        return cmd

    def _child_env(self) -> dict[str, str]:
        # ANTHROPIC_API_KEY вычищаем из subprocess env: при наличии этой
        # переменной Claude Code CLI переключается в "external API key"
        # режим и игнорирует CLI-авторизацию (токен подписки). Если в env
        # placeholder типа `__not_used__` (как в нашем e2e скрипте) — CLI
        # упадёт с "Invalid API key". Чистим явно.
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        env.update(_CHILD_ENV_OVERRIDES)
        env["HOME"] = self.home_dir
        return env

    async def generate_full(
        self, prompt: str, system: Optional[str] = None,
    ) -> dict[str, Any]:
        """Один вызов CLI → {"text", "input_tokens", "output_tokens", "stop_reason"}.

        input_tokens включает кэшированные токены промпта (cache read/creation):
        бюджет считает их по полной цене входа — оценка сверху, а не снизу.
        """
        cmd = self._argv(system)
        os.makedirs(self.home_dir, mode=0o700, exist_ok=True)
        start = time.monotonic()
        try:
            # Prompt — через stdin, чтобы не упереться в лимит argv для
            # длинных инцидентов.
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._child_env(),
                cwd=self.home_dir,
            )
        except FileNotFoundError as e:
            raise RuntimeError(f"claude CLI not found: {self.binary!r}") from e
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(prompt.encode()), timeout=self.timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise RuntimeError(f"claude CLI timed out after {self.timeout}s")
        elapsed = time.monotonic() - start
        if proc.returncode != 0:
            err = (stderr.decode(errors="replace").strip()
                   or stdout.decode(errors="replace").strip())[:800]
            raise RuntimeError(
                f"claude CLI exit {proc.returncode} ({elapsed:.1f}s): {err}"
            )
        out = parse_cli_json(stdout.decode(errors="replace"))
        if not out["text"]:
            raise ValueError(f"claude CLI returned empty output ({elapsed:.1f}s)")
        logger.info(
            "claude_cli ok in %.1fs (len=%d, in=%d, out=%d)",
            elapsed, len(out["text"]), out["input_tokens"], out["output_tokens"],
        )
        return out

    async def generate_content(
        self, prompt: str, system: Optional[str] = None,
    ) -> str:
        return (await self.generate_full(prompt, system=system))["text"]


def parse_cli_json(raw: str) -> dict[str, Any]:
    """Разбор `claude --print --output-format json`.

    Ответ с is_error=true (лимит подписки, отказ авторизации) — исключение,
    а не текст: иначе сообщение об ошибке ушло бы в карточку как разбор.
    """
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise ValueError(f"claude CLI: не JSON на stdout: {raw[:200]!r}") from e
    if not isinstance(data, dict):
        raise ValueError(f"claude CLI: неожиданный JSON: {raw[:200]!r}")
    text = data.get("result")
    if data.get("is_error") or data.get("subtype") not in (None, "success"):
        raise RuntimeError(
            f"claude CLI error ({data.get('subtype')}): {str(text)[:300]}"
        )
    usage = data.get("usage") or {}

    def _n(key: str) -> int:
        try:
            return max(0, int(usage.get(key) or 0))
        except (TypeError, ValueError):
            return 0

    return {
        "text": (text or "").strip() if isinstance(text, str) else "",
        "input_tokens": _n("input_tokens") + _n("cache_creation_input_tokens")
        + _n("cache_read_input_tokens"),
        "output_tokens": _n("output_tokens"),
        "stop_reason": data.get("stop_reason"),
    }
