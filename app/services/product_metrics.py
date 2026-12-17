"""Продуктовые метрики копилота: приносит ли он пользу людям в канале.

Четыре вопроса, на которые раз в неделю смотрят глазами (17.12.2026: по
анализу копилот работал пересыльщиком — разбор был в трети карточек, люди
реагировали на 9 карточек из ~1500 за месяц, ремедиаций ноль):

1. **Шум.** Сколько новых карточек приходится на один уникальный инцидент,
   какая доля карточек шумовая и какая повторяет карточку с тем же ключом
   в пределах часа.
2. **Полнота карточки.** Доля новых карточек, где определён сервис, нода
   названа именем (а не IP), есть runbook-ссылка и есть разбор.
3. **Отклик людей.** Доля карточек, на которые человек отреагировал или
   открыл тред в первые 1–2 часа (MTTA-прокси: время реакции Discord не
   отдаёт, поэтому каждую карточку смотрим один раз, когда ей от 1 до ~2 ч).
4. **Ремедиации.** Решения моста → одобрения → исполнения → verified.

Откуда числа:

* Карточки — счётчики в момент отправки (`record_card_post`/`record_card_patch`,
  без IO). Их видят VictoriaMetrics и недельный отчёт (`increase(...[7d])`).
* Инциденты и ремедиации — лёгкие агрегаты по `kg_incidents` и таблицам
  моста раз в час (`refresh_hourly`); кладутся в Redis, отдаются
  Collector-ом api-процесса как gauge-и. `kg_service_health` не трогаем.
* Отклик — та же часовая задача читает историю канала через Bot API
  (GET, только сообщения нашего вебхука) и копит дневные счётчики в Redis.

Всё за флагами `PRODUCT_METRICS_ENABLED` (часовая задача и gauge-и) и
`PRODUCT_METRICS_WEEKLY_REPORT_ENABLED` (отчёт в #stats). Счётчики карточек
работают всегда: они ничего не читают и не пишут.
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import structlog
from prometheus_client import Counter
from prometheus_client.core import GaugeMetricFamily
from prometheus_client.registry import REGISTRY, Collector

from app.config import settings

log = structlog.get_logger(__name__)

# ── 1–2. Карточки: счётчики в момент отправки ───────────────────────────────

#: `path`: enriched (детерминированная карточка enrich-and-forward) или
#: llm_report (отчёт IncidentPipeline) или lifecycle (штормовая карточка и
#: правка карточки на resolved, card_lifecycle). `action`: post — новое
#: сообщение в канале, patch — правка существующего (повтор внутри окна
#: дедупа, обновление шторма, отметка resolved).
DISCORD_CARDS = Counter(
    "copilot_discord_cards_total",
    "Alert cards delivered to the Discord alert channel",
    ["path", "action"],
)

#: Полнота НОВОЙ карточки (на post, не на patch). `field`/`state`:
#:   service  — yes/no (сервис определён, а не «?»);
#:   node     — name/ip/none (нода в карточке названа именем, IP или её нет);
#:   runbook  — yes/no (есть ссылка на runbook);
#:   rca      — yes/no (есть разбор: «Скорее всего» / осмысленный Root Cause);
#:   noise    — yes/no (карточка помечена шумовой: 🔇 / ROLLOUT-NORMAL);
#:   complete — yes/no (сервис + runbook + разбор одновременно).
#: Кардинальность: 2 пути × 13 пар.
DISCORD_CARD_QUALITY = Counter(
    "copilot_discord_card_quality_total",
    "Completeness of new Discord alert cards",
    ["path", "field", "state"],
)

#: Новая карточка с тем же ключом дедупа, что карточка этого же процесса
#: меньше часа назад (окно PATCH-дедупа короче часа — повтор уходит новым
#: сообщением). Счёт по процессу: у api две реплики, повтор через соседнюю
#: реплику не виден — число занижено, но не завышено.
DISCORD_CARD_REPEATS = Counter(
    "copilot_discord_card_repeats_total",
    "New Discord alert cards repeating a card with the same key within 1h",
    ["path"],
)

REPEAT_WINDOW_SEC = 3600
_RECENT_MAX = 5000
_recent_posts: "OrderedDict[Tuple[str, str], float]" = OrderedDict()
_recent_lock = threading.Lock()

_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_NODE_FIELD_NAMES = {"нода", "node"}
_UNKNOWN_SERVICE = {"", "?", "unknown", "none"}
_NO_RCA_PREFIXES = ("manual triage required", "разбора нет")


def _fields(embed: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(embed, dict):
        return []
    return [f for f in (embed.get("fields") or []) if isinstance(f, dict)]


def card_quality(
    embed: Optional[Dict[str, Any]], service: Optional[str],
) -> Dict[str, str]:
    """Полнота карточки по тому, что реально уходит в канал (embed).

    Считается по итоговому embed-у, а не по контексту обогащения: поле
    могло быть срезано лимитом Discord (`_fit_embed_to_limit`) или не
    показано в компактном режиме — тогда его в карточке нет и для читателя.
    """
    fields = _fields(embed)
    title = str((embed or {}).get("title") or "")
    by_name = {str(f.get("name") or "").strip().lower(): str(f.get("value") or "") for f in fields}

    svc_known = bool(service) and str(service).strip().lower() not in _UNKNOWN_SERVICE

    node_value = next((v for k, v in by_name.items() if k in _NODE_FIELD_NAMES), "")
    if node_value and _IP_RE.search(node_value):
        node = "ip"
    elif node_value:
        node = "name"
    else:
        node = "none"

    runbook = any("runbook" in k for k in by_name) or any(
        "runbook" in v.lower() for v in by_name.values()
    )

    rca = False
    for k, v in by_name.items():
        if "скорее всего" in k:
            rca = bool(v.strip())
        elif k == "root cause":
            rca = bool(v.strip()) and not v.strip().lower().startswith(_NO_RCA_PREFIXES)
        if rca:
            break

    noise = "🔇" in title or "ROLLOUT-NORMAL" in title
    complete = svc_known and runbook and rca
    yn = {True: "yes", False: "no"}
    return {
        "service": yn[svc_known],
        "node": node,
        "runbook": yn[runbook],
        "rca": yn[rca],
        "noise": yn[noise],
        "complete": yn[complete],
    }


def _is_repeat(path: str, key: Optional[str], now: float) -> bool:
    if not key:
        return False
    k = (path, key)
    with _recent_lock:
        prev = _recent_posts.pop(k, None)
        _recent_posts[k] = now
        while len(_recent_posts) > _RECENT_MAX:
            _recent_posts.popitem(last=False)
    return prev is not None and now - prev <= REPEAT_WINDOW_SEC


def record_card_post(
    path: str,
    embed: Optional[Dict[str, Any]],
    service: Optional[str],
    key: Optional[str] = None,
    now: Optional[float] = None,
) -> None:
    """Новая карточка ушла в канал. Без IO, наружу не бросает."""
    try:
        DISCORD_CARDS.labels(path=path, action="post").inc()
        for field_name, state in card_quality(embed, service).items():
            DISCORD_CARD_QUALITY.labels(path=path, field=field_name, state=state).inc()
        if _is_repeat(path, key, time.time() if now is None else now):
            DISCORD_CARD_REPEATS.labels(path=path).inc()
    except Exception as e:  # noqa: BLE001 — метрика не роняет доставку
        log.warning("product_metrics.record_post_failed", error=type(e).__name__)


def record_card_patch(path: str) -> None:
    """Существующая карточка отредактирована (повтор внутри окна дедупа)."""
    try:
        DISCORD_CARDS.labels(path=path, action="patch").inc()
    except Exception as e:  # noqa: BLE001
        log.warning("product_metrics.record_patch_failed", error=type(e).__name__)


# ── 1, 4. Инциденты и ремедиации: агрегаты по БД ───────────────────────────

#: Таблицы мелкие (kg_incidents ~9 МБ, таблицы моста — килобайты), окно 7 д.
#: Колонки времени — naive UTC, как пишет их populator.
_DB_QUERIES: Dict[str, str] = {
    "incidents": (
        "SELECT COUNT(*) AS total,"
        " COUNT(*) FILTER (WHERE noise) AS noise,"
        " COUNT(*) FILTER (WHERE severity IN ('critical', 'warning')) AS routable"
        " FROM kg_incidents WHERE opened_at >= :start AND opened_at < :end"
    ),
    "decisions": (
        "SELECT decision AS k, COUNT(*) AS n FROM kg_remediation_decisions"
        " WHERE created_at >= :start AND created_at < :end GROUP BY decision"
    ),
    "approvals": (
        "SELECT status AS k, COUNT(*) AS n FROM kg_action_approvals"
        " WHERE created_at >= :start AND created_at < :end GROUP BY status"
    ),
    "attempts": (
        "SELECT status AS k, COUNT(*) AS n FROM kg_remediation_attempts"
        " WHERE created_at >= :start AND created_at < :end GROUP BY status"
    ),
}


def _naive_utc(ts: datetime) -> datetime:
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts


def db_aggregates(db: Any, start: datetime, end: datetime) -> Dict[str, Any]:
    """Инциденты и воронка ремедиаций за [start; end). Только SELECT.

    Ошибка одного запроса не роняет остальные: ключ просто отсутствует,
    и отчёт напишет «нет данных», а не ноль.
    """
    from sqlalchemy import text

    params = {"start": _naive_utc(start), "end": _naive_utc(end)}
    out: Dict[str, Any] = {}
    for name, sql in _DB_QUERIES.items():
        try:
            rows = db.execute(text(sql), params).mappings().all()
        except Exception as e:  # noqa: BLE001
            log.warning("product_metrics.db_query_failed", query=name, error=type(e).__name__)
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
            continue
        if name == "incidents":
            row = rows[0] if rows else {}
            out[name] = {k: int(row.get(k) or 0) for k in ("total", "noise", "routable")}
        else:
            out[name] = {str(r["k"]): int(r["n"] or 0) for r in rows}
    return out


def remediation_funnel(agg: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """decisions/approvals/attempts → предложено/одобрено/исполнено/verified."""
    if not all(k in agg for k in ("decisions", "approvals", "attempts")):
        return None
    dec, appr, att = agg["decisions"], agg["approvals"], agg["attempts"]
    return {
        "decisions": sum(dec.values()),
        "blocked": dec.get("block", 0),
        "proposed": dec.get("approve", 0) + dec.get("auto", 0),
        "approved": appr.get("approved", 0),
        "declined": appr.get("declined", 0),
        # applied/verified/verification_failed — команда исполнена.
        "executed": sum(att.get(s, 0) for s in ("applied", "verified", "verification_failed")),
        "verified": att.get("verified", 0),
        "failed": att.get("failed", 0) + att.get("verification_failed", 0),
    }


# ── 3. Отклик людей: история канала через Bot API ──────────────────────────

RESP_MIN_AGE_SEC = 3600
RESP_MAX_AGE_SEC = 3 * 3600
RESP_DAY_TTL_SEC = 35 * 86400
_RESP_SEEN_TTL_SEC = 6 * 3600
_REDIS_PREFIX = "copilot:product"
_DISCORD_API = "https://discord.com/api/v10"


def resp_day_key(day: str) -> str:
    return f"{_REDIS_PREFIX}:resp:{day}"


def _resp_seen_key(msg_id: str) -> str:
    return f"{_REDIS_PREFIX}:resp_seen:{msg_id}"


def _human_reactions(msg: Dict[str, Any]) -> int:
    total = 0
    for r in msg.get("reactions") or []:
        total += max(0, int(r.get("count") or 0) - (1 if r.get("me") else 0))
    return total


def _is_resolved_notice(msg: Dict[str, Any]) -> bool:
    embeds = msg.get("embeds") or []
    title = str((embeds[0] or {}).get("title") or "") if embeds else ""
    return title.startswith("✅")


def classify_response(msg: Dict[str, Any]) -> Dict[str, int]:
    reacted = _human_reactions(msg) > 0
    threaded = bool(msg.get("thread"))
    return {
        "checked": 1,
        "reacted": int(reacted),
        "threaded": int(threaded),
        "responded": int(reacted or threaded),
    }


def scan_card_responses(
    redis_client: Any,
    http: Any,
    now: Optional[datetime] = None,
    max_pages: int = 5,
) -> Dict[str, int]:
    """Посмотреть карточки возрастом 1–3 ч, каждую — один раз.

    Sync (часовая Celery-задача). Читает только GET-ами: вебхук (узнать его
    канал и id) и историю канала ботом. Карточка учитывается в день своего
    поста; повторный прогон её не пересчитает (`resp_seen` с TTL).
    """
    token = getattr(settings, "DISCORD_BOT_TOKEN", None)
    webhook_url = getattr(settings, "DISCORD_WEBHOOK_URL", None)
    if not token or not webhook_url:
        return {"status_skipped": 1}
    now = now or datetime.now(timezone.utc)
    wh = http.get(webhook_url, timeout=10)
    wh.raise_for_status()
    wh_body = wh.json()
    channel_id, webhook_id = wh_body.get("channel_id"), wh_body.get("id")
    if not channel_id or not webhook_id:
        return {"status_skipped": 1}

    headers = {"Authorization": f"Bot {token}"}
    totals: Dict[str, int] = {"checked": 0, "reacted": 0, "threaded": 0, "responded": 0}
    before: Optional[str] = None
    oldest = now - timedelta(seconds=RESP_MAX_AGE_SEC)
    newest = now - timedelta(seconds=RESP_MIN_AGE_SEC)
    for _ in range(max_pages):
        url = f"{_DISCORD_API}/channels/{channel_id}/messages?limit=100"
        if before:
            url += f"&before={before}"
        r = http.get(url, headers=headers, timeout=15)
        r.raise_for_status()
        page = r.json() or []
        if not page:
            break
        reached_end = False
        for msg in page:
            ts = datetime.fromisoformat(str(msg.get("timestamp")).replace("Z", "+00:00"))
            if ts < oldest:
                reached_end = True
                break
            if ts > newest or msg.get("webhook_id") != webhook_id or _is_resolved_notice(msg):
                continue
            msg_id = str(msg.get("id"))
            # SET NX: прогон, наложившийся на предыдущий, карточку не удвоит.
            if not redis_client.set(_resp_seen_key(msg_id), "1", nx=True, ex=_RESP_SEEN_TTL_SEC):
                continue
            verdict = classify_response(msg)
            day_key = resp_day_key(ts.strftime("%Y-%m-%d"))
            for k, v in verdict.items():
                if v:
                    redis_client.hincrby(day_key, k, v)
                totals[k] += v
            redis_client.expire(day_key, RESP_DAY_TTL_SEC)
        if reached_end:
            break
        before = str(page[-1].get("id"))
    return totals


def response_window(redis_client: Any, end: datetime, days: int = 7) -> Optional[Dict[str, int]]:
    """Сумма дневных счётчиков отклика за `days` дней до `end` (не включая)."""
    out: Dict[str, int] = {"checked": 0, "reacted": 0, "threaded": 0, "responded": 0}
    seen_any = False
    for i in range(1, days + 1):
        day = (end - timedelta(days=i)).strftime("%Y-%m-%d")
        h = redis_client.hgetall(resp_day_key(day)) or {}
        if h:
            seen_any = True
        for k in out:
            out[k] += int(h.get(k, 0) or 0)
    return out if seen_any else None


# ── Часовая задача: агрегаты в Redis ───────────────────────────────────────

DB7D_KEY = f"{_REDIS_PREFIX}:db7d"
_DB7D_TTL_SEC = 3 * 3600


def refresh_hourly(db: Any, redis_client: Any, http: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Часовой прогон: агрегаты БД за 7 д → Redis; отклик по свежим карточкам."""
    now = now or datetime.now(timezone.utc)
    agg = db_aggregates(db, now - timedelta(days=7), now)
    agg["ts"] = now.isoformat()
    redis_client.set(DB7D_KEY, json.dumps(agg), ex=_DB7D_TTL_SEC)
    try:
        resp = scan_card_responses(redis_client, http, now=now)
    except Exception as e:  # noqa: BLE001 — Discord недоступен: БД-часть уже сохранена
        log.warning("product_metrics.scan_failed", error=type(e).__name__, message=str(e)[:200])
        resp = {"status_error": 1}
    return {"db": {k: v for k, v in agg.items() if k != "ts"}, "responses": resp}


class ProductMetricsCollector(Collector):
    """gauge-и `copilot_product_*` из Redis в момент скрейпа (api-процесс).

    Нет ключа (флаг выключен, задача не отработала, Redis лёг) — серий нет:
    пустой ряд честнее нуля.
    """

    def collect(self):  # noqa: D102
        from app.metrics import _redis

        client = _redis()
        if client is None:
            return
        try:
            raw = client.get(DB7D_KEY)
            resp = response_window(client, datetime.now(timezone.utc) + timedelta(days=1))
        except Exception as e:  # noqa: BLE001
            log.warning("product_metrics.collect_failed", error=type(e).__name__)
            return
        agg = json.loads(raw) if raw else {}
        if "incidents" in agg:
            fam = GaugeMetricFamily(
                "copilot_product_incidents_7d",
                "Unique incidents opened over the last 7 days",
                labels=["kind"],
            )
            for kind, n in agg["incidents"].items():
                fam.add_metric([kind], float(n))
            yield fam
        funnel = remediation_funnel(agg)
        if funnel is not None:
            fam = GaugeMetricFamily(
                "copilot_product_remediation_7d",
                "Remediation funnel over the last 7 days",
                labels=["stage"],
            )
            for stage, n in funnel.items():
                fam.add_metric([stage], float(n))
            yield fam
        if resp is not None:
            fam = GaugeMetricFamily(
                "copilot_product_card_responses_7d",
                "Alert cards checked at age 1-2h and human responses on them, last 7 days",
                labels=["kind"],
            )
            for k, n in resp.items():
                fam.add_metric([k], float(n))
            yield fam


_collector_registered = False


def register_collector(registry=REGISTRY) -> bool:
    """Подключить gauge-и (api-процесс). Идемпотентно, только при флаге."""
    global _collector_registered
    if _collector_registered or not getattr(settings, "PRODUCT_METRICS_ENABLED", False):
        return False
    try:
        registry.register(ProductMetricsCollector())
    except ValueError:
        pass
    _collector_registered = True
    return True


# ── Недельный отчёт в #stats ───────────────────────────────────────────────

def _pct(num: Optional[float], den: Optional[float]) -> Optional[float]:
    if num is None or not den:
        return None
    return 100.0 * num / den


def _fmt_pct(cur: Optional[float], prev: Optional[float]) -> str:
    if cur is None:
        return "нет данных"
    s = f"{cur:.0f}%"
    if prev is not None:
        d = cur - prev
        s += f" ({'+' if d >= 0 else '−'}{abs(d):.0f} п.п.)"
    return s


def _fmt_num(cur: Optional[float], prev: Optional[float], digits: int = 0) -> str:
    if cur is None:
        return "нет данных"
    s = f"{cur:.{digits}f}"
    if prev is not None:
        d = cur - prev
        s += f" ({'+' if d >= 0 else '−'}{abs(d):.{digits}f})"
    return s


def _div(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or not b:
        return None
    return a / b


async def _vm_cards(vm: Any, offset_days: int) -> Dict[str, Optional[float]]:
    """Счётчики карточек за 7 д (offset_days=7 — предыдущая неделя)."""
    off = f" offset {offset_days}d" if offset_days else ""

    async def q(expr: str) -> Optional[float]:
        if vm is None:
            return None
        return await vm.query_instant(f"sum(increase({expr}[7d]{off}))")

    out: Dict[str, Optional[float]] = {
        "posts": await q('copilot_discord_cards_total{action="post"}'),
        "patches": await q('copilot_discord_cards_total{action="patch"}'),
        "repeats": await q("copilot_discord_card_repeats_total"),
    }
    for field_name, state in (
        ("service", "yes"), ("node", "name"), ("node", "ip"),
        ("runbook", "yes"), ("rca", "yes"), ("noise", "yes"), ("complete", "yes"),
    ):
        out[f"{field_name}_{state}"] = await q(
            f'copilot_discord_card_quality_total{{field="{field_name}",state="{state}"}}'
        )
    return out


async def build_weekly_report(
    db: Any, vm: Any, redis_client: Any, now: Optional[datetime] = None,
) -> str:
    """Markdown недельного отчёта: 7 д против предыдущих 7 д."""
    now = now or datetime.now(timezone.utc)
    week_ago, two_weeks_ago = now - timedelta(days=7), now - timedelta(days=14)
    cur_db = db_aggregates(db, week_ago, now)
    prev_db = db_aggregates(db, two_weeks_ago, week_ago)
    cur_c, prev_c = await _vm_cards(vm, 0), await _vm_cards(vm, 7)
    cur_r = response_window(redis_client, now) if redis_client is not None else None
    prev_r = response_window(redis_client, week_ago) if redis_client is not None else None

    def inc(agg: Dict[str, Any], k: str) -> Optional[int]:
        return (agg.get("incidents") or {}).get(k) if "incidents" in agg else None

    lines = [
        f"📈 **Продуктовые метрики копилота** · {week_ago:%d.%m}–{now:%d.%m}",
        "_7 дней против предыдущих 7; в скобках — изменение_",
        "",
        "**1. Шум**",
        f"  карточек на инцидент: {_fmt_num(_div(cur_c['posts'], inc(cur_db, 'routable')), _div(prev_c['posts'], inc(prev_db, 'routable')), 2)}"
        f" · новых карточек {_fmt_num(cur_c['posts'], prev_c['posts'])},"
        f" инцидентов critical/warning {_fmt_num(inc(cur_db, 'routable'), inc(prev_db, 'routable'))}",
        f"  шумовых карточек: {_fmt_pct(_pct(cur_c['noise_yes'], cur_c['posts']), _pct(prev_c['noise_yes'], prev_c['posts']))}"
        f" · шумовых инцидентов: {_fmt_pct(_pct(inc(cur_db, 'noise'), inc(cur_db, 'total')), _pct(inc(prev_db, 'noise'), inc(prev_db, 'total')))}",
        f"  повторов в пределах часа: {_fmt_pct(_pct(cur_c['repeats'], cur_c['posts']), _pct(prev_c['repeats'], prev_c['posts']))}",
        "",
        "**2. Полнота карточки** (доля новых карточек)",
        f"  сервис определён: {_fmt_pct(_pct(cur_c['service_yes'], cur_c['posts']), _pct(prev_c['service_yes'], prev_c['posts']))}"
        f" · runbook: {_fmt_pct(_pct(cur_c['runbook_yes'], cur_c['posts']), _pct(prev_c['runbook_yes'], prev_c['posts']))}",
        f"  разбор есть: {_fmt_pct(_pct(cur_c['rca_yes'], cur_c['posts']), _pct(prev_c['rca_yes'], prev_c['posts']))}"
        f" · полная (сервис+runbook+разбор): {_fmt_pct(_pct(cur_c['complete_yes'], cur_c['posts']), _pct(prev_c['complete_yes'], prev_c['posts']))}",
    ]
    cur_nodes = (cur_c["node_name"] or 0) + (cur_c["node_ip"] or 0) if cur_c["node_name"] is not None else None
    prev_nodes = (prev_c["node_name"] or 0) + (prev_c["node_ip"] or 0) if prev_c["node_name"] is not None else None
    lines.append(
        f"  нода именем (из карточек с нодой): {_fmt_pct(_pct(cur_c['node_name'], cur_nodes), _pct(prev_c['node_name'], prev_nodes))}"
    )

    lines += ["", "**3. Отклик людей** (реакция или тред в первые 1–2 ч)"]
    if cur_r is None:
        lines.append("  нет данных — нужен PRODUCT_METRICS_ENABLED и бот с правом читать канал")
    else:
        lines.append(
            f"  с откликом: {_fmt_pct(_pct(cur_r['responded'], cur_r['checked']), _pct(prev_r['responded'], prev_r['checked']) if prev_r else None)}"
            f" · проверено {cur_r['checked']}, реакций {cur_r['reacted']}, тредов {cur_r['threaded']}"
        )

    lines += ["", "**4. Ремедиации** (предложено → одобрено → исполнено → verified)"]
    cf, pf = remediation_funnel(cur_db), remediation_funnel(prev_db)
    if cf is None:
        lines.append("  нет данных")
    else:
        def stage(k: str) -> str:
            return _fmt_num(cf[k], pf[k] if pf else None)
        lines.append(
            f"  {stage('proposed')} → {stage('approved')} → {stage('executed')} → {stage('verified')}"
            f" · заблокировано policy {stage('blocked')} из {stage('decisions')} решений"
        )
    return "\n".join(lines)


async def send_weekly_report(db: Any) -> Dict[str, Any]:
    """Точка входа beat-задачи: собрать и отправить в #stats."""
    if not getattr(settings, "PRODUCT_METRICS_WEEKLY_REPORT_ENABLED", False):
        return {"status": "skipped", "reason": "disabled"}
    vm = None
    if settings.VICTORIA_METRICS_URL:
        from app.context.vm_client import VMClient
        vm = VMClient(settings.VICTORIA_METRICS_URL, timeout=15.0)
    from app.metrics import _redis
    content = await build_weekly_report(db, vm, _redis())
    from app.services.discord_service import discord_service
    delivered = await discord_service.send_stats_report(content)
    return {"status": "sent" if delivered else "send_failed", "content_len": len(content)}


__all__ = [
    "DISCORD_CARDS", "DISCORD_CARD_QUALITY", "DISCORD_CARD_REPEATS",
    "card_quality", "record_card_post", "record_card_patch",
    "db_aggregates", "remediation_funnel", "scan_card_responses",
    "response_window", "refresh_hourly", "register_collector",
    "build_weekly_report", "send_weekly_report",
]
