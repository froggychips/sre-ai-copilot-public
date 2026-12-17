"""Читающее API графа: blast radius сервиса с доказательствами.

`GET /kg/blast-radius?namespace=&service=&hops=` → `blast_radius.blast_radius_v2`.
`POST /kg/netpol-preflight` → Celery `netpol_preflight`, `GET /kg/netpol-preflight/{id}` —
результат (TICKET-19745, флаг NETPOL_PREFLIGHT_ENABLED).
Router-level auth — в app.main (`get_current_user`), как у /replay и /kg/incidents.
"""
from __future__ import annotations

from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.knowledge_graph.blast_radius import (DEFAULT_LIMIT, DEFAULT_MAX_HOPS,
                                              blast_radius_v2)

router = APIRouter()


@router.get("/blast-radius")
def get_blast_radius(
    namespace: str = Query(..., min_length=1),
    service: str = Query(..., min_length=1),
    hops: int = Query(DEFAULT_MAX_HOPS, ge=1, le=4),
    limit: int = Query(DEFAULT_LIMIT, ge=1, le=1000),
    include_inactive: bool = False,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    result = blast_radius_v2(
        db, namespace, service, max_hops=hops, limit=limit, include_inactive=include_inactive,
    )
    if result.get("target") is None:
        raise HTTPException(status_code=404, detail="service not found in graph")
    return result


# ── предполётный чек Deny (TICKET-19745) ──────────────────────────────────────
#
# Расчёт — Celery-задача `netpol_preflight` (kubectl get политик + выборка
# kg_observed_flows), здесь только постановка и чтение результата. Обычные
# `def`, не `async def`: постановка в Redis — синхронный вызов, FastAPI
# уводит такие хендлеры в threadpool.


class NetpolPreflightIn(BaseModel):
    policy: Optional[str] = Field(None, description="Имя GNP (или ns/имя NetworkPolicy); пусто — все с Log")
    mode: Literal["log_to_deny", "as_is"] = "log_to_deny"
    candidate_yaml: Optional[str] = Field(None, max_length=256_000,
                                          description="Политики-кандидаты (YAML), ещё не применённые")


@router.post("/netpol-preflight", status_code=202)
def start_netpol_preflight(body: NetpolPreflightIn) -> Dict[str, Any]:
    if not settings.NETPOL_PREFLIGHT_ENABLED:
        raise HTTPException(status_code=404, detail="NETPOL_PREFLIGHT_ENABLED=false")
    from app.workers.tasks import netpol_preflight_task

    task = netpol_preflight_task.delay(policy=body.policy, mode=body.mode,
                                       candidate_yaml=body.candidate_yaml)
    return {"task_id": task.id, "status": "queued"}


@router.get("/netpol-preflight/{task_id}")
def get_netpol_preflight(task_id: str) -> Dict[str, Any]:
    if not settings.NETPOL_PREFLIGHT_ENABLED:
        raise HTTPException(status_code=404, detail="NETPOL_PREFLIGHT_ENABLED=false")
    from app.workers.tasks import celery_app

    res = celery_app.AsyncResult(task_id)
    out: Dict[str, Any] = {"task_id": task_id, "status": res.status}
    if res.successful():
        out["result"] = res.result
    return out
