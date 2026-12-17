"""Кнопка «срезать retention Seq»: разрешение seq-disk-guard-у на prod-namespace.

Зачем. На dev-нодах seq-disk-guard (infra-k8s, monitoring/cronjob-seq-disk-guard.yaml)
режет retention Seq сам и сам возвращает его, когда место восстановилось. Прод
он не трогает: удалённые прод-логи не вернуть, решение за человеком. Карточка
SeqStorageNearLimit для prod-* несёт кнопку, нажатие которой пишет разрешение
в ConfigMap `monitoring/seq-disk-guard-prod-grants`:

    data:
      prod-island5: '{"granted_by": "...", "granted_by_name": "...",
                       "granted_at": "...Z", "expires_at": "...Z",
                       "incident_id": "..."}'

Guard читает разрешение и режет retention лестницей по 1 дню с откатом.
Копилот сам ничего в Seq не пишет: ни ключей Seq, ни HTTP в прод-Seq у него нет.

Повторное нажатие при живом разрешении его НЕ продлевает: продление молча
растягивало бы окно удаления логов за пределы того, что человек одобрил.

Все функции здесь синхронные (Kubernetes API, Redis, Discord) — вызываются
из Celery-задач, не из event loop API.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

import structlog

from app.config import settings

log = structlog.get_logger(__name__)

CUSTOM_ID_PREFIX = "seq_retention:"
TRIGGER_ALERTNAMES = frozenset({"SeqStorageNearLimit"})

# Namespace — ключ ConfigMap и часть custom_id: только то, что допускают оба.
_NS_RE = re.compile(r"^prod-[a-z0-9]([a-z0-9-]{0,50}[a-z0-9])?$")
_DISCORD_API = "https://discord.com/api/v10"


def enabled() -> bool:
    return bool(getattr(settings, "SEQ_RETENTION_BUTTON_ENABLED", False))


def valid_namespace(namespace: Optional[str]) -> bool:
    return bool(namespace) and bool(_NS_RE.match(str(namespace)))


def wants_offer(labels: Optional[Dict[str, Any]], namespace: Optional[str],
                status: Optional[str] = "firing") -> bool:
    """Нужна ли карточке кнопка: флаг, firing, известный alertname, prod-*."""
    if not enabled() or (status or "firing") != "firing":
        return False
    alertname = (labels or {}).get("alertname")
    ns = namespace or (labels or {}).get("namespace")
    return alertname in TRIGGER_ALERTNAMES and valid_namespace(ns)


def custom_id(namespace: str, incident_id: str) -> str:
    # Discord ограничивает custom_id 100 символами.
    return f"{CUSTOM_ID_PREFIX}{namespace}:{incident_id}"[:100]


def parse_custom_id(cid: str) -> Optional[Tuple[str, str]]:
    if not cid.startswith(CUSTOM_ID_PREFIX):
        return None
    parts = cid[len(CUSTOM_ID_PREFIX):].split(":", 1)
    if len(parts) != 2 or not valid_namespace(parts[0]):
        return None
    return parts[0], parts[1]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def is_live(grant: Optional[Dict[str, Any]], now: Optional[datetime] = None) -> bool:
    if not isinstance(grant, dict):
        return False
    expires = _parse_iso(grant.get("expires_at"))
    return expires is not None and expires > (now or datetime.now(timezone.utc))


# ── Kubernetes ────────────────────────────────────────────────────────────


def _core_api() -> Any:
    from kubernetes import client
    from kubernetes import config as k8s_config
    try:
        k8s_config.load_incluster_config()
    except Exception:
        k8s_config.load_kube_config()
    return client.CoreV1Api()


def _read_cm(api: Any) -> Any:
    return api.read_namespaced_config_map(
        settings.SEQ_RETENTION_GRANTS_CONFIGMAP, settings.SEQ_RETENTION_GRANTS_NAMESPACE,
    )


def _grant_of(cm: Any, namespace: str) -> Optional[Dict[str, Any]]:
    raw = (getattr(cm, "data", None) or {}).get(namespace)
    if not raw:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def read_grant(namespace: str, api: Any = None) -> Optional[Dict[str, Any]]:
    """Текущее разрешение по namespace (живое или протухшее) либо None."""
    api = api or _core_api()
    return _grant_of(_read_cm(api), namespace)


@dataclass(frozen=True)
class GrantResult:
    created: bool
    grant: Dict[str, Any]


def write_grant(
    namespace: str, *, user_id: str, user_name: str, incident_id: str,
    now: Optional[datetime] = None, api: Any = None,
) -> GrantResult:
    """Записать разрешение, если живого нет. Живое — вернуть как есть.

    Запись — replace с resourceVersion прочитанного объекта: два нажатия
    одновременно не перезапишут друг друга (409 → перечитать и решить заново).
    ConfigMap и Role создаёт infra-k8s (monitoring/cronjob-seq-disk-guard.yaml) — права
    create у копилота нет и не нужно.
    """
    from kubernetes.client.rest import ApiException

    api = api or _core_api()
    now = now or datetime.now(timezone.utc)
    ttl = timedelta(hours=max(1, int(settings.SEQ_RETENTION_GRANT_TTL_HOURS or 24)))
    for _attempt in range(3):
        cm = _read_cm(api)
        current = _grant_of(cm, namespace)
        if is_live(current, now):
            return GrantResult(created=False, grant=current or {})
        grant = {
            "granted_by": user_id,
            "granted_by_name": user_name,
            "granted_at": _iso(now),
            "expires_at": _iso(now + ttl),
            "incident_id": incident_id,
        }
        data = dict(getattr(cm, "data", None) or {})
        data[namespace] = json.dumps(grant, ensure_ascii=False, sort_keys=True)
        cm.data = data
        try:
            api.replace_namespaced_config_map(
                settings.SEQ_RETENTION_GRANTS_CONFIGMAP,
                settings.SEQ_RETENTION_GRANTS_NAMESPACE,
                cm,
            )
            return GrantResult(created=True, grant=grant)
        except ApiException as e:
            if getattr(e, "status", None) == 409:
                continue
            raise
    raise RuntimeError("seq_retention_grant: конфликт записи ConfigMap трижды подряд")


# ── Дедуп карточек ────────────────────────────────────────────────────────


def _redis() -> Any:
    try:
        import redis
        return redis.from_url(settings.REDIS_URL, socket_timeout=2)
    except Exception:
        return None


def _dedup_key(namespace: str) -> str:
    return f"seq_retention_offer:{namespace}"


def claim_offer(namespace: str) -> bool:
    """Одна карточка с кнопкой на namespace за окно. Redis недоступен — False.

    Fail-closed: без дедупа каждый repeat Alertmanager-а слал бы новую
    карточку с кнопкой.
    """
    r = _redis()
    if r is None:
        return False
    try:
        ttl = max(60, int(settings.SEQ_RETENTION_OFFER_DEDUP_SECONDS or 21600))
        return bool(r.set(_dedup_key(namespace), "1", nx=True, ex=ttl))
    except Exception as e:
        log.warning("seq_retention.claim_failed", error=type(e).__name__)
        return False


def release_offer(namespace: str) -> None:
    r = _redis()
    if r is None:
        return
    try:
        r.delete(_dedup_key(namespace))
    except Exception:
        pass


# ── Discord ───────────────────────────────────────────────────────────────


def offer_payload(namespace: str, incident_id: str, summary: str = "") -> Dict[str, Any]:
    head = f"🛠 **Seq в `{namespace}` упирается в лимит хранилища.**"
    if summary:
        head += f"\n> {summary[:300]}"
    body = (
        "Можно разрешить seq-disk-guard срезать retention лестницей по 1 дню "
        "(7д → 6д → …, пол задаёт guard) с откатом к исходному, когда место "
        f"восстановится. Разрешение действует {int(settings.SEQ_RETENTION_GRANT_TTL_HOURS)} ч.\n"
        "-# Удалённые события не вернутся. Нажатие пишется в audit."
    )
    return {
        "content": f"{head}\n{body}"[:2000],
        "components": [{
            "type": 1,
            "components": [{
                "type": 2, "style": 4,  # DANGER — действие удаляет данные
                "label": "Срезать retention на 1 день",
                "custom_id": custom_id(namespace, incident_id),
            }],
        }],
        "allowed_mentions": {"parse": []},
    }


def _bot_headers() -> Optional[Dict[str, str]]:
    token = getattr(settings, "DISCORD_BOT_TOKEN", None)
    if not token:
        return None
    return {"Authorization": f"Bot {token}", "Content-Type": "application/json"}


def post_offer(payload: Dict[str, Any]) -> bool:
    import httpx

    from app.metrics import discord_failure_reason, record_discord_delivery_failed
    headers = _bot_headers()
    channel_id = getattr(settings, "DISCORD_INCIDENT_CHANNEL_ID", None)
    if not headers or not channel_id:
        log.warning("seq_retention.offer_skipped", reason="no_bot_channel")
        return False
    try:
        r = httpx.post(f"{_DISCORD_API}/channels/{channel_id}/messages",
                       headers=headers, json=payload, timeout=10.0)
    except Exception as e:
        record_discord_delivery_failed("exception", "seq_retention_offer")
        log.warning("seq_retention.offer_failed", error=type(e).__name__)
        return False
    if r.status_code >= 400:
        record_discord_delivery_failed(discord_failure_reason(r.status_code), "seq_retention_offer")
        log.warning("seq_retention.offer_failed", status=r.status_code)
        return False
    return True


def edit_offer(channel_id: str, message_id: str, original_content: str, line: str) -> None:
    """Снять кнопку и дописать итог в карточку. Best-effort."""
    import httpx
    headers = _bot_headers()
    if not headers or not channel_id or not message_id:
        return
    content = (original_content or "").rstrip() + "\n" + line
    try:
        httpx.patch(
            f"{_DISCORD_API}/channels/{channel_id}/messages/{message_id}",
            headers=headers,
            json={"content": content[:2000], "components": [],
                  "allowed_mentions": {"parse": []}},
            timeout=10.0,
        )
    except Exception as e:
        log.warning("seq_retention.edit_failed", error=type(e).__name__)


def followup(interaction_token: str, content: str) -> None:
    """Заменить deferred-ответ нажавшему итоговым текстом. Best-effort."""
    import httpx
    app_id = getattr(settings, "DISCORD_APPLICATION_ID", None)
    if not app_id or not interaction_token:
        return
    try:
        httpx.patch(
            f"{_DISCORD_API}/webhooks/{app_id}/{interaction_token}/messages/@original",
            json={"content": content[:2000], "allowed_mentions": {"parse": []}},
            timeout=10.0,
        )
    except Exception as e:
        log.warning("seq_retention.followup_failed", error=type(e).__name__)


def _hhmm(value: Any) -> str:
    dt = _parse_iso(value)
    return dt.strftime("%d.%m %H:%M UTC") if dt else "?"


def granted_line(grant: Dict[str, Any]) -> str:
    who = grant.get("granted_by")
    mention = f"<@{who}>" if who and str(who).isdigit() else str(grant.get("granted_by_name") or who or "?")
    return (f"✅ Разрешено {mention} до {_hhmm(grant.get('expires_at'))} — "
            "guard возьмёт в течение 10 мин.")


def already_granted_text(grant: Dict[str, Any]) -> str:
    who = grant.get("granted_by_name") or grant.get("granted_by") or "?"
    return (f"ℹ️ Уже разрешено ({who}, до {_hhmm(grant.get('expires_at'))}). "
            "Повторное нажатие разрешение не продлевает.")
