"""discord_delivery_failed_total: недоставка в Discord видна метрикой."""
from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.metrics import DISCORD_DELIVERY_FAILED, discord_failure_reason
from app.services.discord.service import DiscordService


def _value(reason: str, op: str) -> float:
    return DISCORD_DELIVERY_FAILED.labels(reason=reason, op=op)._value.get()


def test_failure_reason_buckets():
    assert discord_failure_reason(429) == "http_429"
    assert discord_failure_reason(400) == "http_4xx"
    assert discord_failure_reason(404) == "http_4xx"
    assert discord_failure_reason(502) == "http_5xx"


@pytest.mark.asyncio
async def test_request_with_ratelimit_counts_http_error():
    resp = MagicMock(status_code=400, text="bad embed")
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)
    before = _value("http_4xx", "post")
    r = await DiscordService()._request_with_ratelimit(client, "post", "https://x", json={})
    assert r is resp
    assert _value("http_4xx", "post") == before + 1


@pytest.mark.asyncio
async def test_request_with_ratelimit_counts_exception_and_reraises():
    client = MagicMock()
    client.patch = AsyncMock(side_effect=RuntimeError("boom"))
    before = _value("exception", "patch")
    with pytest.raises(RuntimeError):
        await DiscordService()._request_with_ratelimit(client, "patch", "https://x", json={})
    assert _value("exception", "patch") == before + 1


@pytest.mark.asyncio
async def test_request_with_ratelimit_success_not_counted():
    resp = MagicMock(status_code=200, text="")
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)
    before = sum(_value(r, "post") for r in ("http_4xx", "http_5xx", "http_429", "exception"))
    await DiscordService()._request_with_ratelimit(client, "post", "https://x", json={})
    after = sum(_value(r, "post") for r in ("http_4xx", "http_5xx", "http_429", "exception"))
    assert after == before
