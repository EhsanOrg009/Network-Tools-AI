"""Administrator endpoints for per-Agent anomaly and analysis history."""

from __future__ import annotations

import time
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from netagent.api.admin_routes import _responses, admin_access
from netagent.database import AnalysisQueueFull
from netagent.services import endpoint_analysis
from netagent.services.endpoint_anomalies import findings
from netagent.services.intelligence.store import Conflict

router = APIRouter(prefix="/api/admin/v1/agents", tags=["مدیریت مدیر شبکه"])
AgentID = Annotated[str, Path(min_length=1, max_length=120, description="شناسهٔ عامل")]
AnalysisID = Annotated[str, Path(pattern=r"^epa_[a-f0-9]{32}$", description="شناسهٔ تحلیل عامل")]
Limit = Annotated[int, Query(ge=1, le=50, description="تعداد رکوردهای صفحه")]
Offset = Annotated[int, Query(ge=0, le=100_000, description="آغاز صفحه")]
Actor = Annotated[str, Depends(admin_access)]


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False,
                              json_schema_extra={"examples": [{
                                  "request_key": "20f769a2-4824-45e0-a11c-98ba9232ffaf", "hours": 24,
                              }]})
    request_key: UUID = Field(description="شناسهٔ یکتای درخواست، برای تلاش دوباره")
    hours: Literal[1, 24, 168, 720] | None = Field(None, description="بازهٔ آماده بر حسب ساعت")
    start_epoch: float | None = Field(None, ge=0, description="شروع بازهٔ سفارشی به ثانیهٔ یونیکس")
    end_epoch: float | None = Field(None, ge=0, description="پایان بازهٔ سفارشی به ثانیهٔ یونیکس")

    @model_validator(mode="after")
    def valid_window(self):
        start, end = self.start_epoch, self.end_epoch
        if self.hours is not None:
            if start is not None or end is not None:
                raise ValueError("بازهٔ آماده و سفارشی را هم‌زمان انتخاب نکنید")
        elif start is None or end is None or not 60 <= end - start <= 720 * 3600:
            raise ValueError("طول بازهٔ سفارشی باید بین یک دقیقه و سی روز باشد")
        return self


def _agent(request: Request, agent_id: str):
    db = request.app.state.db
    if db.get_agent(agent_id) is None:
        raise HTTPException(404, "عامل یافت نشد")
    return db


def _worker_unavailable(request: Request, *, confirm: bool = False) -> str | None:
    state = request.app.state
    if state.ai_worker is None:
        return "کارگر تحلیل هوش مصنوعی فعال نیست."
    last_status = getattr(state.llm, "last_connection_status", None)
    if last_status is None:
        return None
    status = last_status()
    if status["detail"] in {"unchecked", "stale"}:
        if not confirm:
            return None
        # The worker normally probes the provider. A manual start can confirm
        # availability when there has been no recent probe.
        status = state.llm.connection_status()
    if status["ok"]:
        return None
    if status["detail"] == "model_not_found":
        return "مدل پیکربندی‌شده در سرویس هوش مصنوعی پیدا نشد."
    return "سرویس مدل هوش مصنوعی در دسترس نیست."


@router.get(
    "/{agent_id}/anomalies",
    summary="ناهنجاری‌های عامل",
    description="ناهنجاری‌های ثبت‌شده، بازیابی و ارجاع به رخداد در بازهٔ انتخاب‌شده.",
    responses=_responses("صفحهٔ ناهنجاری‌ها", {"items": [], "has_more": False}, not_found="عامل یافت نشد"),
)
def list_anomalies(request: Request, agent_id: AgentID, limit: Limit = 20, offset: Offset = 0,
                   hours: Annotated[int, Query(ge=1, le=720, description="بازه بر حسب ساعت")] = 168):
    db = _agent(request, agent_id)
    now = time.time()
    with db.read_connection() as sql:
        rows = findings(sql, agent_id, now - hours * 3600, now, limit + 1, offset)
    return {"items": rows[:limit], "has_more": len(rows) > limit}


@router.get(
    "/{agent_id}/analyses",
    summary="تاریخچهٔ تحلیل سلامت عامل",
    description="وضعیت کارها، مدل، و حالت جاری پذیرش هوش مصنوعی در این عامل.",
    responses=_responses("صفحهٔ تحلیل‌ها", {"items": [], "has_more": False, "mode": "disabled", "worker_enabled": True},
                         not_found="عامل یافت نشد"),
)
def list_analyses(request: Request, agent_id: AgentID, limit: Limit = 15, offset: Offset = 0):
    db = _agent(request, agent_id)
    rows, has_more = endpoint_analysis.list_jobs(db, agent_id, limit, offset)
    return {"items": rows, "has_more": has_more, "mode": db.intel.mode(),
            "worker_enabled": request.app.state.ai_worker is not None,
            "worker_unavailable_reason": _worker_unavailable(request)}


@router.post(
    "/{agent_id}/analyses", status_code=202,
    summary="ثبت درخواست تحلیل سلامت عامل",
    description="درخواست دستی تحلیل شواهد این عامل را برای پردازش پس‌زمینه در صف ثبت می‌کند.",
    responses={
        **{key: value for key, value in _responses("درخواست ثبت شد", {
            "id": "epa_00000000000000000000000000000000",
        }, conflict=True, not_found="عامل یافت نشد").items() if key != 200},
        202: {"description": "شناسهٔ تحلیل ثبت‌شده", "content": {"application/json": {"examples": {
            "default": {"value": {"id": "epa_00000000000000000000000000000000"}},
        }}}},
        429: {"description": "صف تحلیل پر است"},
        503: {"description": "کارگر تحلیل فعال نیست"},
    },
)
def create_analysis(request: Request, agent_id: AgentID, body: AnalysisRequest, actor: Actor):
    db = _agent(request, agent_id)
    now = time.time()
    if body.end_epoch is not None and body.end_epoch > now:
        raise HTTPException(422, "پایان بازه نباید در آینده باشد")
    unavailable = _worker_unavailable(request, confirm=True)
    if unavailable:
        raise HTTPException(503, unavailable)
    try:
        job_id = endpoint_analysis.admit_manual(
            db, request.app.state.settings, agent_id, actor, str(body.request_key),
            body.hours, body.start_epoch, body.end_epoch, now,
        )
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except AnalysisQueueFull as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": "30"}) from exc
    return {"id": job_id}


@router.get(
    "/{agent_id}/analyses/{analysis_id}",
    summary="گزارش سلامت و شواهد عامل",
    description="مرحلهٔ کار، گزارش ساختارمند، شواهد استنادی و محدودیت‌های پوشش داده را برمی‌گرداند.",
    responses=_responses("تحلیل عامل", {"id": "epa_00000000000000000000000000000000", "status": "PENDING"},
                         not_found="تحلیل یافت نشد"),
)
def analysis(request: Request, agent_id: AgentID, analysis_id: AnalysisID):
    db = _agent(request, agent_id)
    row = endpoint_analysis.get(db, agent_id, analysis_id)
    if row is None:
        raise HTTPException(404, "تحلیل یافت نشد")
    return row
