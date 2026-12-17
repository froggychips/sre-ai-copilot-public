"""Постановка детерминированного моста в Celery из процесса API.

Инцидент 31.10.2026: мост (`bridge.run_bridge_for_incident`) запускался
`asyncio.create_task` прямо в event loop API на КАЖДЫЙ алерт батча
`/store`. Внутри — синхронные `SessionLocal()`/SQL, `enrich_alert_async`,
K8sFacts (kube API) и dry-run: 13 сквадов в crashloop дали десятки задач,
каждая со своим соединением к БД, loop встал, оба пода `sre-ai-api` не
отвечали на пробы, Alertmanager терял вебхуки.

Здесь — только то, что дёшево и не блокирует loop:
  * `wants_bridge(labels)` — флаг + alertname в реестре (кэш в памяти);
  * `api_prefilter_reason(labels)` — ни один playbook с этим alertname не
    примет цель такого вида (под StatefulSet-а/CronJob-а при playbook-е
    только для Deployment) — задачу не ставим (счётчик
    `remediation_bridge_prefiltered_total`);
  * дедуп постановки: Redis `SET NX EX` по (alertname, namespace,
    pod/workload) на REMEDIATION_BRIDGE_ENQUEUE_DEDUP_SECONDS, плюс
    дедуп внутри батча — батч на 30 алертов одного пода даёт одну задачу;
  * `apply_async` задачи `remediation_bridge` (очередь `celery`) в потоке.

Вся работа моста — в воркере. Дедуп предложений (playbook, uid,
incarnation, 6 ч) остаётся внутри задачи (`bridge.claim_proposal`).

Redis недоступен — задачу НЕ ставим (fail-closed): брокер Celery — тот же
Redis, а мост необязателен; лучше пропустить предложение, чем в шторм
висеть на постановке.
"""
from __future__ import annotations

import asyncio
import hashlib
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple

import structlog

from app.config import settings
from app.remediation.bridge import (api_prefilter_reason,
                                    labels_workload_hint, wants_bridge)

if TYPE_CHECKING:
    from app.models.incident import Incident

log = structlog.get_logger()

__all__ = ["enqueue_bridge", "enqueue_dedup_key", "namespace_allowed"]

_ENQUEUE_PREFIX = "copilot:remediation_bridge:enqueue:"
_REDIS_TIMEOUT_SEC = 2.0

_client: Any = None


def _ttl_seconds() -> int:
    try:
        return max(1, int(getattr(settings, "REMEDIATION_BRIDGE_ENQUEUE_DEDUP_SECONDS", 600)))
    except (TypeError, ValueError):
        return 600


def namespace_allowed(namespace: Optional[str]) -> bool:
    """REMEDIATION_BRIDGE_NAMESPACES: пусто — все, иначе префиксы через запятую."""
    raw = str(getattr(settings, "REMEDIATION_BRIDGE_NAMESPACES", "") or "")
    prefixes = [p.strip() for p in raw.split(",") if p.strip()]
    if not prefixes:
        return True
    return bool(namespace) and any(str(namespace).startswith(p) for p in prefixes)


def enqueue_dedup_key(labels: Optional[Dict[str, Any]], namespace: Optional[str] = None) -> str:
    """(alertname, namespace, pod/workload) → короткий хэш.

    Под точнее workload-а: два пода одного Deployment-а в crashloop — один
    и тот же uid цели, их схлопнет дедуп предложений в задаче; здесь же
    отсекаем повторы ОДНОГО алерта (AM пере-шлёт каждые group_interval).
    С REMEDIATION_BRIDGE_API_PREFILTER_ENABLED ключ — имя нагрузки,
    выведенное из лейблов (под Deployment-а → Deployment).
    """
    lb = labels or {}
    target = (
        lb.get("pod") or lb.get("deployment") or lb.get("statefulset")
        or lb.get("daemonset") or lb.get("job_name") or lb.get("service") or "-"
    )
    if getattr(settings, "REMEDIATION_BRIDGE_API_PREFILTER_ENABLED", True):
        # Нагрузка вместо пода: 16 подов одного Deployment-а в пачке — одна
        # задача (цель у них одна, дальше их всё равно схлопнул бы дедуп
        # предложений, но каждая задача успевала обогатить алерт и записать
        # block-решение).
        _, workload = labels_workload_hint(lb)
        target = workload or target
    raw = f"{lb.get('alertname') or '-'}|{namespace or lb.get('namespace') or '-'}|{target}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _count_prefiltered(reason: str) -> None:
    try:
        from app.metrics import REMEDIATION_BRIDGE_PREFILTERED
        REMEDIATION_BRIDGE_PREFILTERED.labels(reason=reason).inc()
    except Exception:  # noqa: BLE001 — метрика не должна ронять постановку
        pass


def _redis() -> Any:
    """Async-клиент Redis (lazy). Синхронный redis-py в API блокировал бы loop."""
    global _client
    if _client is None:
        from redis import asyncio as aioredis
        _client = aioredis.from_url(
            settings.REDIS_URL,
            socket_timeout=_REDIS_TIMEOUT_SEC,
            socket_connect_timeout=_REDIS_TIMEOUT_SEC,
        )
    return _client


async def _claim(key: str) -> bool:
    """True — ключ наш, ставим задачу. Ошибка Redis — False (fail-closed)."""
    try:
        ok = await asyncio.wait_for(
            _redis().set(_ENQUEUE_PREFIX + key, "1", nx=True, ex=_ttl_seconds()),
            timeout=_REDIS_TIMEOUT_SEC,
        )
        return bool(ok)
    except Exception as e:
        log.warning("remediation_bridge.enqueue_claim_failed", error=type(e).__name__)
        return False


async def _release(key: str) -> None:
    try:
        await asyncio.wait_for(_redis().delete(_ENQUEUE_PREFIX + key), timeout=_REDIS_TIMEOUT_SEC)
    except Exception as e:
        log.debug("remediation_bridge.enqueue_release_failed", error=type(e).__name__)


#: Сколько других подов той же нагрузки из пачки уходит в задачу запасными
#: целями. Предложение по нагрузке всё равно одно (дедуп по uid цели).
MAX_SIBLINGS = 4


def _apply_async(
    incident_data: Dict[str, Any], card_key: Optional[str],
    siblings: Optional[List[Dict[str, Any]]] = None,
) -> None:
    from app.workers.tasks import remediation_bridge_task
    kwargs: Dict[str, Any] = {"card_key": card_key}
    if siblings:
        # Только когда есть: задача без kwarg-а совместима со старым воркером.
        kwargs["siblings"] = siblings
    remediation_bridge_task.apply_async(args=[incident_data], kwargs=kwargs)


def _pod_of(incident: "Incident") -> Optional[str]:
    return (incident.labels or {}).get("pod") or None


async def enqueue_bridge(
    incidents: Iterable["Incident"], *, card_key: Optional[str] = None,
) -> int:
    """Поставить мост в Celery для подходящих алертов. Возвращает число задач.

    Пачка схлопывается по нагрузке (`enqueue_dedup_key`), но доказательства
    подов не теряются: остальные поды той же нагрузки из пачки (до
    MAX_SIBLINGS, по одному на под) едут в задачу как `siblings` — если по
    первому поду playbook не прошёл preconditions (у него OOM, а у соседа —
    обычный crashloop), воркер пробует следующих.

    Наружу не бросает: мост — необязательная надстройка, ответ
    Alertmanager-у от него не зависит.
    """
    groups: Dict[str, Tuple["Incident", List["Incident"]]] = {}
    for incident in incidents:
        try:
            if incident.status == "resolved" or not wants_bridge(incident.labels):
                continue
            if not namespace_allowed(incident.namespace or (incident.labels or {}).get("namespace")):
                continue
            reason = api_prefilter_reason(incident.labels)
            if reason is not None:
                _count_prefiltered(reason)
                continue
            key = enqueue_dedup_key(incident.labels, incident.namespace)
            if key in groups:
                _count_prefiltered("batch_duplicate")
                head, siblings = groups[key]
                pod = _pod_of(incident)
                seen_pods = {_pod_of(head)} | {_pod_of(s) for s in siblings}
                if pod and pod not in seen_pods and len(siblings) < MAX_SIBLINGS:
                    siblings.append(incident)
                continue
            groups[key] = (incident, [])
        except Exception as e:
            log.warning("remediation_bridge.enqueue_error", error=type(e).__name__)

    queued = 0
    for key, (incident, siblings) in groups.items():
        try:
            if not await _claim(key):
                continue
            try:
                # apply_async — синхронный publish в брокер: в поток, чтобы
                # медленный Redis не останавливал loop.
                await asyncio.to_thread(
                    _apply_async, incident.model_dump(mode="json"), card_key,
                    [s.model_dump(mode="json") for s in siblings],
                )
            except Exception as e:
                await _release(key)
                log.warning("remediation_bridge.enqueue_failed", error=type(e).__name__)
                continue
            queued += 1
        except Exception as e:
            log.warning("remediation_bridge.enqueue_error", error=type(e).__name__)
    if queued:
        log.info("remediation_bridge.enqueued", tasks=queued, card=bool(card_key))
    return queued
