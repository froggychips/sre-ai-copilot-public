"""Тексты карточки алерта без разбора: «система», русская суть, короткая цитата.

ЗАЧЕМ. LLM-RCA выключен, и карточка /enrich-and-forward собиралась так:
заголовок `<alertname> · <сервис|нода|под|?>`, TL;DR — первые 80 символов
summary, тело — `annotations.description[:600]` дословно. Сверка 17.12.2026
(30 дней): у 285 карточек в заголовке «?», в 455 — IP:порт пода
node-exporter'а (он подставляется шаблоном правила в description), почти везде
вместо разбора — английский текст правила vmalert, у 38 тело пустое.

Модуль — чистые функции от меток и текстов, без I/O: рендер карточки зовёт их
из event loop, и ходить куда-то отсюда нельзя.

  * `system_label` — что сломалось, если сервиса нет: Seq/NATS/ClickHouse/
    VictoriaMetrics по семейству алерта, иначе namespace, хост пробы, job;
  * `gist_ru` — короткая русская суть по шаблону семейства алерта; без
    шаблона — «Сработало правило X: <объект>»;
  * `short_original` — исходное описание одной строкой до N символов, IP:порт
    экспортера заменён на имя ноды;
  * `labels_line` — ключевые метки одной строкой для карточки с пустым телом.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.services.alert_target import exporter_source

Labels = Dict[str, str]

# ── Система ─────────────────────────────────────────────────────────────────

#: Семейство алерта → подпись системы. Первое совпадение выигрывает. Подпись
#: дополняется namespace (если есть) или нодой: «Seq · <ns>», «etcd · <node>».
_SYSTEM_FAMILIES: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    # TooHighSlowInsertsRate — правило самой VictoriaMetrics (vmsingle), не ClickHouse.
    (re.compile(r"^(TooHighSlowInsertsRate|TooManyLogs|TooManyScrapeErrors|"
                r"RecordingRulesNoData|VictoriaMetrics)"), "VictoriaMetrics"),
    (re.compile(r"^Seq"), "Seq"),
    (re.compile(r"^Nats"), "NATS"),
    (re.compile(r"^ClickHouse"), "ClickHouse"),
    (re.compile(r"^Goldpinger|^PodNetwork"), "сеть подов (Goldpinger)"),
    (re.compile(r"^Calico"), "Calico"),
    (re.compile(r"^Etcd"), "etcd"),
    (re.compile(r"^Cloudflare|^DnsExplicitRecord"), "Cloudflare"),
    (re.compile(r"^Adjust"), "выгрузка Adjust"),
    (re.compile(r"^(Island|Shared|Town|Map)Db|^Cnpg|^Pg[A-Z]"), "PostgreSQL"),
    (re.compile(r"^Copilot"), "sre-ai-copilot"),
)

_IP_PORT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")


def _probe_target(labels: Labels) -> Optional[str]:
    """`host/path` цели blackbox-пробы из `instance`/`target`, если это URL."""
    raw = (labels.get("instance") or labels.get("target") or "").strip()
    if "://" not in raw:
        return None
    try:
        u = urlparse(raw)
        host = u.hostname
    except ValueError:  # кривой URL (например, «http://[bad») — цель пробы неизвестна
        return None
    if not host:
        return None
    path = (u.path or "").rstrip("/")
    return f"{host}{path}"[:80]


def system_label(
    labels: Labels, *, namespace: Optional[str] = None, node: Optional[str] = None,
) -> Optional[str]:
    """Человеческое имя объекта алерта без сервиса, None — сказать нечего.

    Используется вместо «?» в заголовке и как «Система» в теле.
    """
    labels = labels or {}
    alertname = labels.get("alertname") or ""
    ns = namespace or labels.get("namespace") or None
    if ns == "?":  # заглушка списка namespace'ов карточки
        ns = None
    node = node or labels.get("node") or None
    if node and ns and exporter_source(labels):
        ns = None  # ns экспортера (monitoring), а не объекта
    where = ns or node
    for rx, name in _SYSTEM_FAMILIES:
        if rx.search(alertname):
            return f"{name} · {where}" if where else name
    if node:
        return f"нода {node}"
    probe = _probe_target(labels)
    if probe:
        return f"проба {probe}"
    if ns:
        return f"namespace {ns}"
    job = (labels.get("job") or "").strip()
    if job and not _IP_PORT_RE.fullmatch(job):
        return f"job {job}"
    return None


# ── Русская суть ────────────────────────────────────────────────────────────

def _obj(labels: Labels, *keys: str) -> Optional[str]:
    for k in keys:
        v = (labels.get(k) or "").strip()
        if v:
            return v
    return None


def _code(v: Optional[str]) -> str:
    return f"`{v}`" if v else ""


def _join(*parts: str) -> str:
    return " ".join(p for p in parts if p)


def _where(labels: Labels, node: Optional[str]) -> str:
    """« в <ns>» / « на ноде <node>» — хвост фразы."""
    ns = _obj(labels, "namespace")
    n = node or _obj(labels, "node")
    # У алерта через экспортер (node-exporter, KSM) `namespace` — ns самого
    # экспортера (monitoring), а не объекта: для нодового алерта он лишний.
    if n and ns and exporter_source(labels):
        ns = None
    if n and not ns:
        return f"на ноде {_code(n)}"
    if ns and n:
        return f"в {_code(ns)} (нода {_code(n)})"
    return f"в {_code(ns)}" if ns else ""


Gist = Callable[[Labels, Optional[str]], str]

#: Шаблоны русской сути: (regex по alertname, функция(labels, node) → фраза).
#: Фраза — одна строка без точки в конце; объект — в обратных кавычках.
_GIST_TEMPLATES: Tuple[Tuple["re.Pattern[str]", Gist], ...] = (
    (re.compile(r"^CPUThrottlingHigh$"), lambda lb, n: _join(
        "CPU-троттлинг контейнера", _code(_obj(lb, "container")),
        f"пода {_code(_obj(lb, 'pod'))}" if _obj(lb, "pod") else "", _where(lb, n),
        "— упирается в CPU-лимит")),
    (re.compile(r"^KubePodCrashLooping$"), lambda lb, n: _join(
        "Под", _code(_obj(lb, "pod")), _where(lb, n), "перезапускается в цикле (CrashLoopBackOff)")),
    (re.compile(r"^KubePodNotReady$|PodStuckNotReady$"), lambda lb, n: _join(
        "Под", _code(_obj(lb, "pod")), _where(lb, n), "долго не переходит в Ready")),
    (re.compile(r"^KubeContainerWaiting$"), lambda lb, n: _join(
        "Контейнер", _code(_obj(lb, "container")), "пода", _code(_obj(lb, "pod")),
        "висит в ожидании старта")),
    (re.compile(r"^Kube(Deployment|StatefulSet|DaemonSet)ReplicasMismatch$|^KubeDaemonSetNotScheduled$"),
     lambda lb, n: _join("Не все реплики",
                        _code(_obj(lb, "deployment", "statefulset", "daemonset")),
                        _where(lb, n), "готовы")),
    (re.compile(r"^Kube(Deployment|StatefulSet|DaemonSet)RolloutStuck$|RolloutStuck$"),
     lambda lb, n: _join("Раскатка", _code(_obj(lb, "deployment", "statefulset", "daemonset")),
                        _where(lb, n), "застряла")),
    (re.compile(r"GenerationMismatch$"), lambda lb, n: _join(
        "Новая версия", _code(_obj(lb, "deployment", "statefulset", "daemonset")),
        _where(lb, n), "ещё не раскатана")),
    (re.compile(r"^KubeJob(Failed|NotCompleted)$"), lambda lb, n: _join(
        "Job", _code(_obj(lb, "job_name")), _where(lb, n), "не завершился успешно")),
    (re.compile(r"^KubeHpa"), lambda lb, n: _join(
        "HPA", _code(_obj(lb, "horizontalpodautoscaler")), _where(lb, n),
        "не может держать нужное число реплик")),
    (re.compile(r"^KubePdb"), lambda lb, n: _join(
        "PDB", _code(_obj(lb, "poddisruptionbudget")), _where(lb, n), "— мало здоровых подов")),
    (re.compile(r"^KubePersistentVolume(FillingUp|Usage)"), lambda lb, n: _join(
        "Том", _code(_obj(lb, "persistentvolumeclaim")), _where(lb, n), "заполняется")),
    (re.compile(r"ContainerMemory|MemoryNearLimit|MemoryWillHitLimit"), lambda lb, n: _join(
        "Память контейнера", _code(_obj(lb, "container", "pod")), _where(lb, n), "близко к лимиту")),
    (re.compile(r"^TargetDown$"), lambda lb, n: _join(
        "Цель скрейпа", _code(_obj(lb, "job", "service")), _where(lb, n), "не отвечает")),
    (re.compile(r"^ScrapePoolHasNoTargets$"), lambda lb, n: _join(
        "У скрейпа", _code(_obj(lb, "scrape_job", "job")), "нет ни одной цели")),
    (re.compile(r"EndpointDown$"), lambda lb, n: _join(
        "Проба", _code(_probe_target(lb) or _obj(lb, "instance")), "не отвечает")),
    (re.compile(r"RestartsSpike$"), lambda lb, n: _join("Всплеск рестартов подов", _where(lb, n))),
    (re.compile(r"AlertSurge$"), lambda lb, n: _join("Всплеск алертов", _where(lb, n))),
    (re.compile(r"^NodeFilesystem|DiskBelow\d+pctFree|DiskWillFill|NodeDiskWillEvict|"
                r"DevNodeDisk"), lambda lb, n: _join("Мало места на диске", _where(lb, n))),
    (re.compile(r"^NodeDiskIOSaturation$"), lambda lb, n: _join(
        "Диск перегружен по IO", _where(lb, n))),
    (re.compile(r"^NodeMemory|NodeMemoryWillExhaust"), lambda lb, n: _join(
        "Память ноды на исходе", _where(lb, n))),
    (re.compile(r"^Node(SystemSaturation|CPUHighUsage|LoadHigh)$"), lambda lb, n: _join(
        "Нода перегружена по CPU/нагрузке", _where(lb, n))),
    (re.compile(r"^NodeClock"), lambda lb, n: _join("Часы не синхронизированы", _where(lb, n))),
    (re.compile(r"^NodeProcsBlocked$"), lambda lb, n: _join(
        "Много процессов заблокировано на IO", _where(lb, n))),
    (re.compile(r"^KubeNodeNotReady$|^KubeNodeUnreachable$"), lambda lb, n: _join(
        "Нода", _code(n or _obj(lb, "node")), "не в Ready")),
    (re.compile(r"^KubeletPleg"), lambda lb, n: _join("Kubelet тормозит (PLEG)", _where(lb, n))),
    (re.compile(r"^SeqStorage"), lambda lb, n: _join("Seq", _where(lb, n), "упирается в лимит хранилища")),
    (re.compile(r"^SeqLicense"), lambda lb, n: _join("Seq", _where(lb, n), "— проблема с лицензией")),
    (re.compile(r"^SeqUnreachable"), lambda lb, n: _join("Seq", _where(lb, n), "недоступен")),
    (re.compile(r"^SeqAnonymous"), lambda lb, n: _join("Seq", _where(lb, n), "пускает без входа")),
    (re.compile(r"^NatsClientConnectionsDropped$"), lambda lb, n: _join(
        "NATS", _where(lb, n), "— резко упало число клиентских подключений")),
    (re.compile(r"^NatsClientSlowConsumers$"), lambda lb, n: _join(
        "NATS", _where(lb, n), "— медленные потребители")),
    (re.compile(r"^NatsJetStream"), lambda lb, n: _join(
        "NATS JetStream", _where(lb, n), "— проблема со стримами/консьюмерами")),
    (re.compile(r"^ClickHouse.*ReplicaLag"), lambda lb, n: "ClickHouse: реплика отстаёт"),
    (re.compile(r"^ClickHouse.*Readonly"), lambda lb, n: "ClickHouse: реплика ушла в read-only"),
    (re.compile(r"^TooHighSlowInsertsRate$"), lambda lb, n: (
        "VictoriaMetrics: много медленных вставок — не хватает памяти под индекс")),
    (re.compile(r"Backup(Stale|CheckMissing)|DumpStale|ExportStale"), lambda lb, n: _join(
        "Бэкап/выгрузка давно не обновлялись", _where(lb, n))),
    (re.compile(r"Goldpinger"), lambda lb, n: "Goldpinger: нет данных о сетевой связности подов"),
)


def _generic_gist(labels: Labels, node: Optional[str], obj: Optional[str]) -> str:
    alertname = labels.get("alertname") or "алерт"
    tail = _code(obj) if obj else _where(labels, node)
    return _join("Сработало правило", _code(alertname), f"— {tail}" if tail else "")


def gist_ru(
    labels: Labels, *, node: Optional[str] = None, obj: Optional[str] = None,
) -> str:
    """Короткая русская суть алерта (≤200 символов), всегда непустая.

    `obj` — то, что карточка уже определила как объект (сервис/система); идёт
    в общий шаблон, если для alertname своего нет.
    """
    labels = labels or {}
    alertname = labels.get("alertname") or ""
    text = ""
    for rx, fn in _GIST_TEMPLATES:
        if rx.search(alertname):
            try:
                text = fn(labels, node)
            except Exception:  # noqa: BLE001 — шаблон не должен ронять карточку
                text = ""
            break
    if not text:
        text = _generic_gist(labels, node, obj)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:200]


# ── Исходное описание ───────────────────────────────────────────────────────

def humanize_instance(text: str, labels: Labels, node: Optional[str] = None) -> str:
    """Заменить в тексте `instance` экспортера (IP:порт) на имя ноды.

    Шаблоны чартовых правил node-exporter'а пишут в description
    `{{ $labels.instance }}` — IP:порт пода экспортера, по которому человек
    ноду не узнает. Имя ноды (метка `node`, её дописывает node_resolver)
    ставим вместо адреса. Нет ноды — текст как есть.
    """
    node = node or (labels or {}).get("node")
    instance = ((labels or {}).get("instance") or "").strip()
    if not text or not node or not instance or not _IP_PORT_RE.fullmatch(instance):
        return text
    return text.replace(instance, node)


def short_original(
    text: Optional[str], labels: Labels, *, node: Optional[str] = None, limit: int = 200,
) -> str:
    """Исходное описание правила одной строкой до `limit` символов."""
    if not text:
        return ""
    one = re.sub(r"\s+", " ", humanize_instance(text, labels, node)).strip()
    if len(one) > limit:
        one = one[: limit - 1].rstrip() + "…"
    return one


_KEY_LABELS = ("namespace", "pod", "container", "node", "job", "instance", "service")


def labels_line(labels: Labels, *, node: Optional[str] = None) -> str:
    """Ключевые метки одной строкой: `namespace=… · pod=…`. Пусто — нечего."""
    labels = dict(labels or {})
    if node and not labels.get("node"):
        labels["node"] = node
    parts: List[str] = []
    for k in _KEY_LABELS:
        v = (labels.get(k) or "").strip()
        if not v:
            continue
        if k == "instance" and labels.get("node") and _IP_PORT_RE.fullmatch(v):
            continue  # IP пода экспортера при известной ноде — шум
        parts.append(f"`{k}={v[:80]}`")
    return " · ".join(parts)


def card_description(
    *,
    labels: Labels,
    description: Optional[str],
    summary: Optional[str],
    node: Optional[str],
    obj: Optional[str],
    has_analysis: bool,
) -> List[str]:
    """Строки тела карточки: суть, «Разбора нет», цитата исходника / метки.

    `has_analysis` — у карточки есть детерминированная гипотеза («Скорее
    всего»): тогда «Разбора нет» не пишем.
    """
    labels = labels or {}
    alertname = labels.get("alertname") or ""
    gist = gist_ru(labels, node=node, obj=obj)
    head = gist if has_analysis else f"**Разбора нет.** {gist}"
    lines = [head]
    # summary по умолчанию = alertname (Incident.from_alertmanager): это не текст.
    src = (description or "").strip()
    if not src and summary and summary.strip() and summary.strip() != alertname:
        src = summary.strip()
    orig = short_original(src, labels, node=node)
    if orig:
        lines.append(f"> {orig}")
    else:
        ll = labels_line(labels, node=node)
        if ll:
            lines.append(ll)
    return lines
