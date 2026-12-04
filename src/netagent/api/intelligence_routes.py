"""Administrative Event Intelligence API, protected by the shared router guard."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import Field

from netagent.api.admin_routes import _responses, admin_access
from netagent.database import AnalysisQueueFull
from netagent.services.intelligence import queries
from netagent.services.intelligence.correlation import transition
from netagent.services.intelligence.gate import request_manual
from netagent.services.intelligence.policy import Definition, Mode, Policy, Rule
from netagent.services.intelligence.store import Conflict

router = APIRouter(prefix="/api/admin/v1/intelligence", tags=["مدیریت مدیر شبکه"])
Subject = Annotated[int, Path(ge=1, description="شناسهٔ گروه یا رخداد")]
Limit = Annotated[int, Query(ge=1, le=100, description="تعداد ردیف هر صفحه")]
Offset = Annotated[int, Query(ge=0, description="آغاز صفحه")]
Actor = Annotated[str, Depends(admin_access)]


class ConfigRequest(Definition):
    mode: Mode
    policy: Policy
    expected_version: int = Field(ge=0)


class StateRequest(Definition):
    status: Literal["ACKNOWLEDGED", "RECOVERED", "CLOSED", "OPEN"]
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=400, pattern=r"\S")


class ManualRequest(Definition):
    request_key: str = Field(min_length=36, max_length=36)
    investigation: bool = False


def checked(fn, *args):
    try:
        return fn(*args)
    except KeyError as exc:
        raise HTTPException(404, "رکورد یافت نشد") from exc
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except AnalysisQueueFull as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": "30"}) from exc


@router.get(
    "/summary",
    summary="آمار گروه‌ها و رخدادها",
    description="سیاست فعال، شمارش واقعی و تخمین کار تحلیل را برمی‌گرداند.",
    responses={
        k: v for k, v in _responses("آمار و سیاست", {"mode": "disabled", "groups": 0}).items() if k != 422
    },
)
def summary(request: Request):
    result = queries.summary(request.app.state.db.intel)
    result.update(
        model=request.app.state.settings.llm_model, worker_enabled=request.app.state.ai_worker is not None
    )
    return result


@router.put(
    "/config",
    summary="تنظیم پردازش رخدادها",
    description="تغییر نسخه‌دار و حسابرسی‌شدهٔ حالت و سیاست گروه‌بندی.",
    responses=_responses("تنظیمات ثبت شد", {"version": 1}, conflict=True),
)
def configure(request: Request, body: ConfigRequest, actor: Actor):
    store = request.app.state.db.intel
    checked(store.configure, body.mode, body.policy, body.expected_version, actor)
    return summary(request)


@router.get(
    "/rules",
    summary="مشاهدهٔ قواعد هم‌بستگی",
    description="نسخهٔ جاری هر قاعده و شروط ساختاریافتهٔ آن.",
    responses={k: v for k, v in _responses("فهرست قواعد", {"items": []}).items() if k != 422},
)
def rules(request: Request):
    store = request.app.state.db.intel
    with store.db._lock:
        return {"items": [r.model_dump() for r in store.rules()]}


@router.put(
    "/rules",
    summary="ثبت نسخهٔ قاعدهٔ هم‌بستگی",
    description="تعریف یک قاعدهٔ محدود و نسخه‌دار با ثبت هویت مدیر.",
    responses=_responses("قاعدهٔ ثبت‌شده", {"version": 1}, conflict=True),
)
def put_rule(request: Request, body: Rule, actor: Actor):
    checked(request.app.state.db.intel.put_rule, body, actor)
    return body.model_dump()


@router.get(
    "/subjects",
    summary="فهرست گروه‌ها یا رخدادها",
    description="جست‌وجو و صفحه‌بندی شواهد گروه‌بندی‌شده و رخدادهای مرتبط.",
    responses=_responses("فهرست نتیجه", {"items": [], "total": 0}),
)
def subjects(
    request: Request,
    kind: Literal["GROUP", "INCIDENT"] = Query(description="نوع موضوع"),
    limit: Limit = 30,
    offset: Offset = 0,
    severity: int | None = Query(None, ge=1, le=255, description="شدت سوریکاتا"),
    q: str | None = Query(None, max_length=200, description="امضا، دسته یا عنوان"),
    src_ip: str | None = Query(None, max_length=64, description="نشانی مبدأ"),
    dest_ip: str | None = Query(None, max_length=64, description="نشانی مقصد"),
    hours: int | None = Query(None, ge=1, le=8760, description="بازهٔ متحرک تا زمان پرس‌وجو، بر حسب ساعت"),
    since: float | None = Query(None, ge=0, allow_inf_nan=False, description="ابتدای بازه به ثانیهٔ یونیکس"),
    until: float | None = Query(None, ge=0, allow_inf_nan=False, description="پایان بازه به ثانیهٔ یونیکس"),
    status: Literal["OPEN", "ESCALATED", "ARCHIVED", "ACKNOWLEDGED", "RECOVERED", "CLOSED"] | None = Query(
        None, description="وضعیت گروه یا رخداد"
    ),
    ai: Literal["NONE", "PENDING", "PROCESSING", "DEFERRED", "COMPLETED", "FAILED"] | None = Query(
        None, description="وضعیت آخرین تحلیل"
    ),
):
    if hours is not None:
        if since is not None or until is not None:
            raise HTTPException(422, "فقط یکی از بازهٔ متحرک و بازهٔ ثابت را انتخاب کنید")
        until = request.app.state.db.intel.clock()
        since = until - hours * 3600
    if since is not None and until is not None and since > until:
        raise HTTPException(422, "بازهٔ زمانی نامعتبر است")
    return queries.subjects(
        request.app.state.db.intel,
        kind,
        limit=limit,
        offset=offset,
        severity=severity,
        q=q,
        src_ip=src_ip,
        dest_ip=dest_ip,
        since=since,
        until=until,
        status=status,
        ai=ai,
    )


@router.get(
    "/subjects/{sid}",
    summary="جزئیات موضوع امنیتی",
    description="مشخصات گروه یا رخداد و نمونه‌های محدود شاهد.",
    responses=_responses("موضوع", {"id": 1, "kind": "GROUP"}, not_found="موضوع یافت نشد"),
)
def subject(request: Request, sid: Subject):
    return checked(queries.detail, request.app.state.db.intel, sid)


@router.get(
    "/subjects/{sid}/history",
    summary="تاریخچه و روابط موضوع",
    description="شواهد اصلی، تصمیم‌ها، تحلیل‌ها و تغییرات وضعیت به صورت صفحه‌بندی‌شده.",
    responses=_responses("تاریخچه", {"items": [], "total": 0}, not_found="موضوع یافت نشد"),
)
def history(
    request: Request,
    sid: Subject,
    section: Literal["members", "related", "analyses", "decisions", "lifecycle"] = Query(
        description="بخش تاریخچه"
    ),
    limit: Limit = 30,
    offset: Offset = 0,
):
    return checked(queries.page, request.app.state.db.intel, sid, section, limit, offset)


@router.get(
    "/alerts/{alert_id}",
    summary="مشاهدهٔ شاهد اصلی",
    description="رکورد هشدار به همراه متن کامل رویداد اصلی برای بررسی مدیر.",
    responses=_responses("شاهد خام", {"id": 1, "event_id": 1}, not_found="هشدار یافت نشد"),
)
def raw_alert(request: Request, alert_id: int = Path(ge=1, description="شناسهٔ هشدار اصلی")):
    row = request.app.state.db.get_alert(alert_id)
    if row is None:
        raise HTTPException(404, "هشدار یافت نشد")
    return row


@router.post(
    "/subjects/{sid}/analyze",
    summary="درخواست تحلیل شواهد",
    description="درخواست دستی و قابل پیگیری برای تحلیل یا بررسی ذخیره‌شده، با سقف ظرفیت صف.",
    responses={**_responses("شناسهٔ تحلیل", {"job_id": 1}, conflict=True), 429: {"description": "صف پر است"}},
)
def analyze(request: Request, sid: Subject, body: ManualRequest, actor: Actor):
    try:
        key = str(UUID(body.request_key))
    except ValueError as exc:
        raise HTTPException(422, "شناسهٔ درخواست نامعتبر است") from exc
    db = request.app.state.db
    with db.read_connection() as sql:
        if sql.execute("SELECT 1 FROM endpoint_incidents WHERE incident_id=?", (sid,)).fetchone():
            raise HTTPException(409, "تحلیل رخداد متریک از صفحهٔ همین عامل در دسترس است")
    return {"job_id": checked(request_manual, db.intel, sid, actor, key, body.investigation)}


@router.post(
    "/incidents/{sid}/transition",
    summary="تغییر وضعیت رخداد",
    description="ثبت گذار مجاز با دلیل، بررسی نسخه و حسابرسی مدیر.",
    responses=_responses(
        "وضعیت جدید", {"id": 1, "status": "ACKNOWLEDGED"}, not_found="رخداد یافت نشد", conflict=True
    ),
)
def update_incident(request: Request, sid: Subject, body: StateRequest, actor: Actor):
    checked(
        transition,
        request.app.state.db.intel,
        sid,
        body.status,
        body.expected_version,
        actor,
        body.reason.strip(),
    )
    return subject(request, sid)
