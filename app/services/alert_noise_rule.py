"""Статическое правило шума: алерт × класс namespace × контейнер.

Зачем. Замер 18.11.2026 по `kg_incidents` за 7 дней: 3525 из ~3900
инцидентов — одиночный `CPUThrottlingHigh`, ещё 4759 переоткрытий на них же.
3081 инцидент — стенды (`squad-*`), почти всегда контейнер `metrics`
(сайдкар-экспортер Postgres с крошечным CPU-лимитом). Действия по такому
алерту нет: стенд живёт на общей dev-ноде, лимит сайдкара задан чартом.
Полезный сигнал стендов (KubePodCrashLooping) в этом потоке тонул.

В отличие от остальных видов шума (rollout, meta, gen-mismatch — решение
обогащения по живому состоянию кластера) это правило ЧИСТОЕ: только лейблы
алерта и настройки. Ни SQL, ни kubectl — его можно звать на пути вебхука.

Потребители:
  * `auto_populator.populate_from_incident` — пишет `raw.noise_rule` в
    kg_alerts и передаёт вид шума в `incidents.attach_alert`;
  * читатели kg_alerts (stuck-alerts, дайджесты) — фильтр `raw.noise_rule`;
  * мост remediation может спросить `noise_rule_kind` до сбора фактов.
"""
from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any, Iterable, Mapping, Optional

from app.config import settings

#: Вид шума в `kg_incidents.extras["noise_fingerprints"]` и `kg_alerts.raw`.
NOISE_KIND_RULE = "static_rule"
#: Ключ в `kg_alerts.raw`: значение — вид шума (сейчас всегда NOISE_KIND_RULE).
RAW_NOISE_KEY = "noise_rule"


#: Имя пода, созданного CronJob-ом: `<cronjob>-<ts минут, 8+ цифр>-<5 символов>`
#: (Job `<cronjob>-<ts>` → под `<job>-<rand5>`). Владельца в лейблах
#: CPUThrottlingHigh нет (только namespace/pod/container), а правило обязано
#: оставаться чистым — поэтому только форма имени. Голый Job (`<job>-<rand5>`)
#: по имени неотличим от пода DaemonSet-а и сюда не попадает.
_CRONJOB_POD_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?-\d{8,}-[a-z0-9]{5}$")


def _matches(value: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(value, p) for p in patterns if p)


def is_cronjob_pod(pod: str) -> bool:
    """Под по форме имени создан CronJob-ом."""
    return bool(pod) and bool(_CRONJOB_POD_RE.match(pod))


def _batch_noise(labels: Mapping[str, Any], ns: str, subject: str) -> bool:
    """Пакетная нагрузка (бэкап, CronJob): троттлинг — норма, действия нет.

    Замер 17.12.2026 за 30 дней: 1857 инцидентов CPUThrottlingHigh — сайдкары
    и поды бэкапов (message-db-backup, town-db-replica-backup в прод-ns,
    gitlab-backup), медиана жизни 5–20 мин, 1664 из них открылись через
    30 мин – 2 ч после закрытия предыдущего (тот же бэкап, следующий прогон).
    Включается по частям: шаблоны контейнеров и CronJob-поды — отдельно, оба
    ограничены ALERT_NOISE_RULE_BATCH_NAMESPACES (раскатка по одному ns).
    """
    ns_patterns = settings.ALERT_NOISE_RULE_BATCH_NAMESPACES or []
    if not ns or not _matches(ns, ns_patterns):
        return False
    batch_containers = settings.ALERT_NOISE_RULE_BATCH_CONTAINERS or []
    if subject and batch_containers and _matches(subject, batch_containers):
        return True
    if getattr(settings, "ALERT_NOISE_RULE_CRONJOB_PODS", False):
        return is_cronjob_pod(str(labels.get("pod") or ""))
    return False


def noise_rule_kind(
    labels: Mapping[str, Any],
    namespace: Optional[str] = None,
    *,
    service: Optional[str] = None,
) -> Optional[str]:
    """Вид шума по статическому правилу или None.

    Совпадение = alertname из списка И (namespace по шаблону ИЛИ контейнер из
    списка «шум в любом namespace»). Внутри совпавшего namespace список
    `ALERT_NOISE_RULE_CONTAINERS` сужает правило; пустой — любой контейнер.
    Шаблоны — fnmatch, с учётом регистра. Контейнер берётся из лейбла
    `container`; если его нет — сравнивается имя сервиса.

    Отдельная ветка — пакетная нагрузка (см. `_batch_noise`): контейнер по
    ALERT_NOISE_RULE_BATCH_CONTAINERS (`*-backup`) или под CronJob-а, в
    namespace из ALERT_NOISE_RULE_BATCH_NAMESPACES.
    """
    if not getattr(settings, "ALERT_NOISE_RULE_ENABLED", False):
        return None
    alertname = str(labels.get("alertname") or "")
    if not alertname or alertname not in set(settings.ALERT_NOISE_RULE_ALERTNAMES or []):
        return None
    ns = str(namespace or labels.get("namespace") or "")
    subject = str(labels.get("container") or service or "")

    any_ns_containers = settings.ALERT_NOISE_RULE_CONTAINERS_ANY_NAMESPACE or []
    if subject and _matches(subject, any_ns_containers):
        return NOISE_KIND_RULE
    if _batch_noise(labels, ns, subject):
        return NOISE_KIND_RULE
    if not ns or not _matches(ns, settings.ALERT_NOISE_RULE_NAMESPACES or []):
        return None
    containers = settings.ALERT_NOISE_RULE_CONTAINERS or []
    if containers and not (subject and _matches(subject, containers)):
        return None
    return NOISE_KIND_RULE


def skip_incident_for(alertname: str, severity: Optional[str]) -> bool:
    """Алерт пишется в kg_alerts, но инцидента не заводит.

    INCIDENT_SKIP_INFO_ALERTNAMES — alertname-ы, которые с severity
    info/none (или без severity) инцидентом не являются: в Discord они и так
    не идут (маршрут severity=info → /store), а в kg_incidents давали 46%
    строк. Тот же alertname с warning/critical инцидент заводит как раньше.
    """
    names = getattr(settings, "INCIDENT_SKIP_INFO_ALERTNAMES", None) or []
    if not alertname or alertname not in set(names):
        return False
    return (severity or "").strip().lower() in ("", "info", "none")


def is_rule_noise_raw(raw: Any) -> bool:
    """Строка kg_alerts помечена статическим правилом (см. RAW_NOISE_KEY)."""
    return isinstance(raw, dict) and bool(raw.get(RAW_NOISE_KEY))


def reports_exclude_rule_noise() -> bool:
    """Скрывать ли помеченные алерты из stuck-alerts и дайджестов."""
    return bool(getattr(settings, "ALERT_NOISE_RULE_EXCLUDE_FROM_REPORTS", True))
