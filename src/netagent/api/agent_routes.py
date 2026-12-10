"""Agent API (v1): the single communication channel for endpoint agents.

Same FastAPI application and port as the rest of the product — a versioned
route prefix is not a separate listener. Agents authenticate with their
individual bearer credential (issued at enrollment, stored hashed).
Administrator credentials do NOT work here, and agent credentials do NOT
work on /api/admin/v1.

All Persian OpenAPI metadata lives next to the handlers. Example values are
illustrative only — they are not runtime data of any particular machine.
"""

from __future__ import annotations

import re
import hashlib
import json
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Header, Path, Query, Request
from fastapi.responses import JSONResponse

from netagent.config import Settings
from netagent.database import Database
from netagent.schemas import (
    ClaimRequest,
    EnrollRequest,
    HeartbeatRequest,
    InventoryRequest,
    MetricBatchSubmission,
    RegistrationRequest,
    SimpleAck,
    TaskResultRequest,
    TrafficSampleRequest,
)
from netagent.security import canonical_json
from netagent.security import verify_admin_token  # noqa: F401 (re-exported for tests)
from netagent.services import agents as agent_service
from netagent.services import tasks as task_service
from netagent.services.agents import (
    AgentAuthError,
    EnrollmentError,
    authenticate_agent,
    enroll_agent,
    ingest_inventory,
)

router = APIRouter(prefix="/api/agent/v1")

_ERR_401 = {"value": {"detail": "اعتبارنامه‌ی عامل نامعتبر یا ارسال‌نشده است."}}
_ERR_403_REVOKED = {"value": {"detail": "این عامل باطل (revoked) شده است."}}


def _responses(description: str, example: Any, **errors: Any) -> dict[int, Any]:
    responses: dict[int, Any] = {
        200: {
            "description": description,
            "content": {"application/json": {"examples": {"default": {"value": example}}}},
        },
        422: {
            "description": "ورودی نامعتبر است؛ ساختار detail شرح خطا را می‌دهد.",
            "content": {"application/json": {"examples": {"validation": {
                "value": {"detail": [
                    {"type": "missing", "loc": ["body", "enrollment_token"],
                     "msg": "Field required"}
                ]}}}}},
        },
    }
    if errors.get("auth", True):
        responses[401] = {
            "description": "اعتبارنامه‌ی عامل ارسال نشده یا نامعتبر است (Bearer).",
            "content": {"application/json": {"examples": _ERR_401}},
        }
    if errors.get("revoked"):
        responses[403] = {
            "description": "عامل باطل شده است.",
            "content": {"application/json": {"examples": _ERR_403_REVOKED}},
        }
    if errors.get("not_found"):
        responses[404] = {
            "description": errors["not_found"],
            "content": {"application/json": {"examples": {"default": {
                "value": {"detail": "task not found"}}}}},
        }
    if errors.get("conflict"):
        responses[409] = {
            "description": errors["conflict"],
            "content": {"application/json": {"examples": {"default": {
                "value": {"detail": "task status is 'succeeded'",
                          "rejection_reason": "task status is 'succeeded', not 'dispatched'; result was not stored"}}}}},
        }
    return responses


def _ctx(request: Request) -> tuple[Database, Settings]:
    return request.app.state.db, request.app.state.settings


def _agent_or_error(request: Request, authorization: str | None) -> dict[str, Any]:
    db, settings = _ctx(request)
    try:
        return authenticate_agent(db, authorization)
    except AgentAuthError as exc:
        message = str(exc)
        if "revoked" in message:
            raise HTTPException(status_code=403, detail=message) from exc
        raise HTTPException(status_code=401, detail=message) from exc


# ---------------------------------------------------------------------------
# Enrollment (no agent credential yet)
# ---------------------------------------------------------------------------


@router.post(
    "/enroll",
    tags=["Endpoint Agent"],
    summary="ثبت‌نام عامل نقطه‌پایان و دریافت اعتبارنامه",
    description=(
        "اولین فراخوانی هر عامل: با توکن ثبت‌نام یک‌بارمصرف (صادرشده توسط "
        "مدیر) هویت می‌سازد و اعتبارنامه‌ی اختصاصی می‌گیرد. توکن فقط یک‌بار "
        "قابل استفاده است و پس از انقضا رد می‌شود. `agent_token` فقط در همین "
        "پاسخ نمایش داده می‌شود؛ عامل باید آن را در فایل وضعیت محلی با دسترسی "
        "محدود ذخیره کند. این نقطه‌پایان اعتبارنامه‌ی مدیر را هم قبول نمی‌کند؛ "
        "دو نوع اعتبارنامه کاملاً جداست."
    ),
    responses=_responses(
        "شناسه و اعتبارنامه‌ی عامل به‌همراه تنظیمات دوره‌ای (heartbeat/inventory).",
        {
            "agent_id": "agt_9f2c41ba07c3",
            "agent_token": "agt_xJ9… (نمونه؛ مقدار واقعی در پاسخ می‌آید)",
            "server_time_epoch": 1769646600.5,
            "heartbeat_interval_seconds": 30,
            "inventory_interval_seconds": 300,
            "max_task_result_bytes": 262144,
        },
        auth=False,
    ),
)
def enroll(request: Request, body: EnrollRequest) -> dict[str, Any]:
    db, settings = _ctx(request)
    limiter = getattr(request.app.state, "enroll_limiter", None)
    if limiter is None:
        limiter = _RateLimiter(max_events=settings.registration_rate_limit_per_hour, window_seconds=3600)
        request.app.state.enroll_limiter = limiter
    if not limiter.allow(_client_ip(request)):
        raise HTTPException(status_code=429, detail="تعداد درخواست‌های ثبت‌نام بیش از حد مجاز است.")
    try:
        agent, token = enroll_agent(db, settings, body, origin="agent-api")
    except EnrollmentError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    db.record_audit(
        actor="agent-api", action="agent.enroll", target=agent["id"],
        detail={"hostname": body.hostname, "origin_ip": request.client.host if request.client else None},
    )
    return {
        "agent_id": agent["id"],
        "agent_token": token,
        "server_time_epoch": time.time(),
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
        "inventory_interval_seconds": settings.agent_inventory_interval_seconds,
        "max_task_result_bytes": settings.agent_max_task_result_bytes,
    }


# ---------------------------------------------------------------------------
# Authenticated agent endpoints
# ---------------------------------------------------------------------------


_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$")


def _parse_monitored_services(raw: str) -> list[str]:
    out: list[str] = []
    for part in (raw or "").split(","):
        name = part.strip()
        if name and _SERVICE_NAME_RE.fullmatch(name) and name not in out:
            out.append(name)
            if len(out) >= 32:
                break
    return out


def _category_metric_intervals(request: Request, db: Database) -> dict[str, int]:
    metric_store = getattr(request.app.state, "metric_store", None)
    if metric_store is None:
        from netagent.services.metric_store import SqliteMetricStore
        metric_store = SqliteMetricStore(db)
    category_map = {
        "system.cpu.": "cpu",
        "system.memory.": "memory",
        "system.swap.": "swap",
        "system.disk.filesystem.": "filesystem",
        "system.disk.usage_percent": "filesystem",
        "system.disk.io.": "disk_io",
        "network.interface.": "network",
        "system.service.": "service",
        "system.sensor.": "sensor",
    }
    intervals: dict[str, int] = {}
    for item in metric_store.list_items(enabled_only=True):
        cat = item.metadata.get("category") if isinstance(item.metadata, dict) else None
        if not cat:
            cat = next((c for prefix, c in category_map.items() if item.key.startswith(prefix)), None)
        if not cat:
            continue
        bounded = max(5, min(86400, int(item.interval_seconds)))
        if cat not in intervals or bounded < intervals[cat]:
            intervals[cat] = bounded
    return intervals


@router.post(
    "/heartbeat",
    tags=["Endpoint Agent"],
    summary="ارسال ضربان (heartbeat) عامل",
    description=(
        "ثبت حیات عامل و به‌روزرسانی IPهای اعلامی و نسخه. پاسخ شامل تنظیم "
        "دوره‌ی ضربان و اعلام `inventory_due` است تا عامل بداند چه زمانی "
        "فهرست‌برداری کامل بفرستد. عامل بی‌ضربان، *stale* گزارش می‌شود نه "
        "خاموش؛ مرکز هیچ‌وقت نبودِ ضربان را قطعیتِ خاموشی نمی‌داند."
    ),
    responses=_responses(
        "تأیید ضربان و تنظیمات بعدی.",
        {
            "accepted": True,
            "agent_status": "active",
            "server_time_epoch": 1769646600.5,
            "heartbeat_interval_seconds": 30,
            "inventory_due": False,
            "max_task_result_bytes": 262144,
        },
        revoked=True,
    ),
)
def heartbeat(
    request: Request,
    body: HeartbeatRequest,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "این اعتبارنامه مخصوص Endpoint Agent است و در مسیرهای مدیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    ok = db.agent_heartbeat(
        agent["id"],
        claimed_ips=body.claimed_ips,
        heartbeat_interval=settings.agent_heartbeat_interval_seconds,
        stale_after=settings.agent_heartbeat_timeout_seconds,
        agent_version=body.agent_version,
        hostname=body.hostname,
        platform=body.platform.os_family if body.platform else None,
        capabilities=body.capabilities,
    )
    if not ok:
        raise HTTPException(status_code=403, detail="agent credential is revoked")
    inventory_due = time.time() - _iso_to_epoch(agent.get("latest_inventory_at")) > settings.agent_inventory_interval_seconds
    metric_policy = request.app.state.scheduler.endpoint_policy(agent["id"])
    from netagent.services.signing import key_id
    signing_enabled = bool((settings.task_signing_key or "").strip())
    return {
        "accepted": True,
        "agent_status": "active",
        "server_time_epoch": time.time(),
        "heartbeat_interval_seconds": settings.agent_heartbeat_interval_seconds,
        "inventory_due": inventory_due,
        "snapshot_receipts": True,
        "traffic_enabled": settings.traffic_monitoring_enabled,
        "inventory_interval_seconds": settings.agent_inventory_interval_seconds,
        "metrics_enabled": settings.agent_metrics_enabled,
        "metrics_interval_seconds": settings.agent_metrics_interval_seconds,
        "metric_intervals": _category_metric_intervals(request, db),
        "monitored_services": _parse_monitored_services(settings.agent_monitored_services),
        "max_metric_payload_bytes": settings.metric_max_payload_bytes,
        "max_task_result_bytes": settings.agent_max_task_result_bytes,
        "task_signing_protocol": 2,
        "task_signing_key_id": key_id(settings) if signing_enabled else None,
        "screenshot_max_bytes": settings.screenshot_max_bytes,
        "control_only_polling": True,
        **metric_policy,
    }


@router.get(
    "/signing-key", tags=["Endpoint Agent"], summary="دریافت کلید امضای مستقل همین عامل",
    description="فقط عامل فعال با توکن خودش کلید نسخهٔ ۲ خود را می‌گیرد؛ کلید مادر هرگز ارسال نمی‌شود. ارتباط باید TLS باشد.",
    responses=_responses("کلید مستقل همین عامل؛ در log یا prompt قرار نمی‌گیرد.",
                         {"protocol_version": 2, "algorithm": "HMAC-SHA256", "key_id": "example", "key": "example-only"}, revoked=True),
)
def signing_key(request: Request, authorization: str | None = Header(default=None, description="Bearer توکن اختصاصی عامل.")):
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    if not settings.task_signing_key:
        raise HTTPException(status_code=403, detail="امضای تسک غیرفعال است.")
    from netagent.services.signing import agent_credential
    key, version_id = agent_credential(settings, agent["id"])
    return JSONResponse({"protocol_version": 2, "algorithm": "HMAC-SHA256", "agent_id": agent["id"],
                         "key_id": version_id, "key": key},
                        headers={"Cache-Control": "no-store"})


def _iso_to_epoch(value: str | None) -> float:
    from datetime import datetime

    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return 0.0


# ---------------------------------------------------------------------------
# Automatic registration (no token; administrator approves from the dashboard)
# ---------------------------------------------------------------------------

from netagent.services.enrollment import (  # noqa: E402
    RegistrationError,
    ClaimError,
    _RateLimiter,
    claim_request,
    register_request,
)

# Per-source-IP sliding window for the two open endpoints (bounded memory).
# The claim endpoint is polled by waiting agents (default poll ~5s), so its
# ceiling is much higher than registration's.
_registration_limiter = _RateLimiter(max_events=30, window_seconds=3600)
_claim_limiter = _RateLimiter(max_events=1200, window_seconds=3600)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post(
    "/register",
    tags=["Endpoint Agent"],
    summary="معرفی خودکار عامل بدون توکن (در انتظار تأیید مدیر)",
    description=(
        "عاملِ ثبت‌نام‌نشده اطلاعات اولیه‌ی **اعلامی** خود را می‌فرستد و سرور "
        "درخواست را با وضعیت `PENDING_APPROVAL` ذخیره می‌کند. هیچ اعتبارنامه‌ای "
        "صادر نمی‌شود تا مدیر شبکه از داشبورد تأیید کند. ثبت‌نام دوباره‌ی همان "
        "هویت (با همان `identity_key_hash`) درخواست قبلی را به‌روزرسانی می‌کند، "
        "نه رکورد جدید. محدودیت نرخ بر اساس IP مبدأ اعمال می‌شود و درخواست "
        "بی‌پاسخ منقضی می‌گردد. این نقطه‌پایان باز است اما فقط اطلاعات "
        "غیرحساس و بدون اعتماد ذخیره می‌کند."
    ),
    responses={
        200: {
            "description": "درخواست ثبت/به‌روزرسانی شد؛ وضعیت فعلی برمی‌گردد.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "request_id": "9f2c41ba07c34d5e8a1b2c3d4e5f6071",
                "status": "PENDING_APPROVAL",
                "expires_at": "2026-11-01T10:00:00+00:00",
                "poll_hint": "POST /api/agent/v1/register/{request_id}/claim",
            }}}}},
        },
        403: {
            "description": "ثبت‌نام خودکار غیرفعال است یا این هویت قبلاً ثبت شده است.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "detail": "ثبت‌نام خودکار روی این سرور غیرفعال است (ALLOW_AUTO_REGISTRATION)."}}}}},
        },
        422: _responses("", {})[422],
        429: {
            "description": "محدودیت نرخ از این IP مبدأ.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "detail": "تعداد درخواست‌های ثبت‌نام از این IP بیش از حد مجاز است."}}}}},
        },
    },
)
def register(
    request: Request,
    body: RegistrationRequest,
) -> dict[str, Any]:
    db, settings = _ctx(request)
    _registration_limiter.max_events = settings.registration_rate_limit_per_hour
    if not _registration_limiter.allow(_client_ip(request)):
        raise HTTPException(status_code=429,
                            detail="تعداد درخواست‌های ثبت‌نام از این IP بیش از حد مجاز است.",
                            headers={"Retry-After": str(int(_registration_limiter.window))})
    try:
        stored = register_request(
            db, settings,
            request_id=body.request_id,
            identity_key_hash=body.identity_key_hash,
            hostname=body.hostname,
            platform=body.platform,
            agent_version=body.agent_version,
            claimed_ips=body.claimed_ips,
            mac=body.mac,
            gateway=body.gateway,
        )
    except RegistrationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return {
        "request_id": stored["id"],
        "status": stored["status"],
        "expires_at": stored.get("expires_at"),
        "poll_hint": "POST /api/agent/v1/register/{request_id}/claim",
    }


@router.post(
    "/register/{request_id}/claim",
    tags=["Endpoint Agent"],
    summary="پیگیری وضعیت ثبت‌نام و دریافت اعتبارنامه پس از تأیید",
    description=(
        "عامل با کلید هویت محلی خود وضعیت درخواست را می‌پرسد؛ تطبیق هش، مالکیت "
        "همان درخواست‌دهنده‌ی اولیه را اثبات می‌کند. تا تأیید مدیر، پاسخ "
        "`PENDING_APPROVAL` است. پس از تأیید، **فقط یک‌بار** `agent_id` و "
        "`agent_token` صادر و عامل دائمی ساخته می‌شود؛ فراخوانی‌های بعدی فقط "
        "`ENROLLED` برمی‌گردانند. درخواست ردشده دلیل رد را می‌دهد و هیچ "
        "اعتبارنامه‌ای صادر نمی‌شود."
    ),
    responses={
        200: {
            "description": "وضعیت درخواست؛ در حالت APPROVED اعتبارنامه یک‌بارمصرف داخل پاسخ است.",
            "content": {"application/json": {"examples": {
                "default": {"value": {"status": "PENDING_APPROVAL",
                                      "note": "درخواست در انتظار تأیید مدیر شبکه است."}},
                "approved": {"value": {"status": "APPROVED",
                                       "agent_id": "agt_9f2c41ba07c3",
                                       "agent_token": "agt_… (نمونه؛ مقدار واقعی یک‌بار می‌آید)"}},
                "rejected": {"value": {"status": "REJECTED",
                                       "reason": "دستگاه ناشناس است"}},
            }}},
        },
        404: {
            "description": "درخواستی با این شناسه وجود ندارد.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "detail": "درخواست ثبت‌نام یافت نشد."}}}}},
        },
        422: _responses("", {})[422],
        429: {
            "description": "محدودیت نرخ از این IP مبدأ.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "detail": "تعداد درخواست‌ها از این IP بیش از حد مجاز است."}}}}},
        },
    },
)
def claim(
    request: Request,
    body: ClaimRequest,
    request_id: str = Path(description="شناسه‌ی درخواست دریافتی از POST /register.",
                           examples=["9f2c41ba07c34d5e8a1b2c3d4e5f6071"]),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    if not _claim_limiter.allow(_client_ip(request)):
        raise HTTPException(status_code=429,
                            detail="تعداد درخواست‌ها از این IP بیش از حد مجاز است.",
                            headers={"Retry-After": str(int(_claim_limiter.window))})
    try:
        result = claim_request(db, settings, request_id=request_id, identity_key=body.identity_key,
                               credential_hash=body.credential_hash)
    except ClaimError as exc:
        message = str(exc)
        status = 404 if "یافت نشد" in message else 403
        raise HTTPException(status_code=status, detail=message) from exc
    return result


def _persist_snapshot(db, agent_id, kind, body, persist):
    if not body.delivery_id:
        return persist()
    if body.collected_at_epoch is None:
        raise HTTPException(status_code=422, detail="collected_at_epoch is required for a snapshot delivery")
    digest = hashlib.sha256(canonical_json(body.model_dump(mode="json"))).hexdigest()
    with db.transaction():
        receipt = db.get_snapshot_receipt(agent_id, kind, body.delivery_id)
        if receipt:
            if receipt["digest"] != digest:
                raise HTTPException(status_code=409, detail="snapshot delivery id was used with different content")
            result = json.loads(receipt["summary_json"])
        else:
            result = persist()
            db.record_snapshot_receipt(agent_id, kind, body.delivery_id, digest, result)
    return {**result, "ack": {"status": "stored", "agent_id": agent_id, "kind": kind,
                              "delivery_id": body.delivery_id}}


@router.post(
    "/inventory",
    tags=["Endpoint Agent"],
    summary="ارسال فهرست‌برداری کامل نقطه‌پایان",
    description=(
        "بار ساختاریافته‌ی inventory: پلتفرم، رابط‌های شبکه، آدرس‌ها، "
        "شبکه‌های متصل، DNS و وضعیت جمع‌آورنده‌ها. مرکز آن را در تاریخچه‌ی "
        "محدود ذخیره می‌کند و مشاهده‌های شبکه‌ی مستقیماً متصل را در فهرست "
        "شبکه‌ها ثبت می‌کند (بدون مجازسازی خودکار اسکن). هر جمع‌آورنده باید "
        "وضعیت صریح بدهد؛ مقدار ساختگی مجاز نیست."
    ),
    responses=_responses(
        "خلاصه‌ی ذخیره‌سازی: تعداد رابط‌ها و مشاهده‌های شبکه.",
        {
            "stored": True,
            "interfaces": 3,
            "network_observations": 2,
            "server_time_epoch": 1769646600.5,
        },
        revoked=True,
    ),
)
def inventory(
    request: Request,
    body: InventoryRequest,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "این اعتبارنامه مخصوص Endpoint Agent است و در مسیرهای مدیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    try:
        summary = _persist_snapshot(db, agent["id"], "inventory", body,
                                    lambda: ingest_inventory(db, settings, agent["id"], body))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    summary["server_time_epoch"] = time.time()
    return summary


@router.post(
    "/traffic",
    tags=["Endpoint Agent"],
    summary="گزارش دوره‌ای متادیتای ترافیک همان سیستم",
    description=(
        "شمارنده‌های بایت هر رابط + فهرست اتصال‌های فعال (فقط متادیتا؛ بدون "
        "payload). سرور نرخ upload/download را از اختلاف دو نمونه‌ی متوالی "
        "می‌سازد؛ ریست شمارنده (بوت) نرخ ساختگی تولید نمی‌کند. این قابلیت فقط "
        "ترافیک **سیستم خود عامل** را می‌بیند — مشاهده‌ی کل LAN به Port Mirroring "
        "نیاز دارد و ادعای آن نادرست است. داده با نگه‌داری محدود ذخیره می‌شود."
    ),
    responses=_responses(
        "تعداد نمونه‌های ذخیره‌شده.",
        {"stored": 2, "server_time_epoch": 1793594400.5},
        revoked=True,
    ),
)
def traffic(
    request: Request,
    body: TrafficSampleRequest,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "توکن مدیر در این مسیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    if not settings.traffic_monitoring_enabled:
        if body.delivery_id:
            raise HTTPException(status_code=503, detail="traffic monitoring disabled", headers={"Retry-After": "60"})
        return {"stored": 0, "detail": "traffic monitoring disabled on server",
                "server_time_epoch": time.time()}
    if body.collected_at_epoch is not None and body.collected_at_epoch > time.time() + 300:
        raise HTTPException(status_code=422, detail="collected_at_epoch is in the future")
    samples = [
        {
            "interface": iface.interface,
            "rx_bytes": iface.rx_bytes,
            "tx_bytes": iface.tx_bytes,
            "connections": None,
        }
        for iface in body.interfaces[:20]
    ]
    # connections snapshot rides on the first interface sample (per-endpoint list)
    conns = [c.model_dump() for c in body.connections[: settings.traffic_max_connections_per_sample]]
    if samples and conns:
        samples[0]["connections"] = conns
    result = _persist_snapshot(
        db, agent["id"], "traffic", body,
        lambda: db.insert_traffic_samples(agent["id"], samples, retention=settings.traffic_retention_samples_per_agent,
                                          collected_epoch=body.collected_at_epoch if body.delivery_id else None),
    )
    result["server_time_epoch"] = time.time()
    return result


@router.post(
    "/metrics",
    tags=["Endpoint Agent"],
    summary="ارسال دوره‌ای نمونه‌های متریک عامل",
    description=(
        "دریافت دسته‌ای نمونه‌های متریک عملکردی (پردازنده، حافظه، دیسک، رابط‌های شبکه) "
        "از عامل احرازهویت‌شده. داده‌ها در قالب سری زمانی نرمال‌سازی‌شده ذخیره می‌شوند."
    ),
    responses={
        **_responses(
            "تأیید ذخیره‌سازی نمونه‌های متریک.",
            {"stored": 5, "series_updated": 3, "server_time_epoch": 1793594400.5},
            revoked=True,
        ),
        409: {"description": "دریافت متریک غیرفعال است یا شناسه تحویل با محتوای متفاوت تکرار شده است.",
              "content": {"application/json": {"examples": {"default": {"value": {"detail": "delivery_id was already used with different samples"}}}}}},
        413: {"description": "بدنه متریک از سقف بایت مجاز بیشتر است.",
              "content": {"application/json": {"examples": {"default": {"value": {"detail": "بدنهٔ متریک بیش از حد مجاز است."}}}}}},
    },
)
def submit_metrics(
    request: Request,
    body: MetricBatchSubmission,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "توکن مدیر در این مسیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    if not settings.agent_metrics_enabled:
        raise HTTPException(status_code=409, detail="دریافت متریک عامل غیرفعال است.")
    metric_store = getattr(request.app.state, "metric_store", None)
    if metric_store is None:
        from netagent.services.metric_store import SqliteMetricStore
        metric_store = SqliteMetricStore(db)

    from netagent.services.metric_store import MetricBatchRejected, MetricDeliveryConflict
    from netagent.services.endpoint_catalog import configured_services
    inventory = (db.get_latest_inventory(agent["id"]) or {}).get("inventory") or {}
    allowed_services = list(dict.fromkeys(configured_services(getattr(settings, "agent_monitored_services", "")) +
                                         configured_services(inventory.get("monitored_services", []))))
    try:
        return metric_store.ingest_agent_delivery(
            [sample.model_dump() for sample in body.samples],
            agent_id=agent["id"], delivery_id=body.delivery_id,
            max_series=getattr(settings, "agent_metric_max_series", 8192),
            max_resources=getattr(settings, "agent_metric_max_resources", 1024),
            allowed_services=allowed_services,
        )
    except MetricDeliveryConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except MetricBatchRejected as exc:
        raise HTTPException(status_code=422, detail={"errors": exc.errors}) from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post(
    "/status",
    tags=["Endpoint Agent"],
    summary="گزارش وضعیت زمان اجرای عامل",
    description=(
        "به‌روزرسانی وضعیت اختیاری عامل: نسخه، قابلیت‌های فعال و پیام کوتاه. "
        "برای اعلام تغییر قابلیت‌ها (مثلاً فعال شدن اجرای اسکریپت مدیریتی) "
        "بدون انتظار برای دوره‌ی inventory مناسب است."
    ),
    responses=_responses(
        "تأیید دریافت وضعیت.",
        {"ok": True, "detail": "status updated", "server_time_epoch": 1769646600.5},
        revoked=True,
    ),
)
def agent_status(
    request: Request,
    body: HeartbeatRequest,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "این اعتبارنامه مخصوص Endpoint Agent است و در مسیرهای مدیر پذیرفته نمی‌شود."
        ),
    ),
) -> SimpleAck:
    db, _ = _ctx(request)
    agent = _agent_or_error(request, authorization)
    ok = db.agent_heartbeat(
        agent["id"],
        claimed_ips=body.claimed_ips,
        heartbeat_interval=None,
        agent_version=body.agent_version,
        hostname=body.hostname,
        platform=body.platform.os_family if body.platform else None,
        capabilities=body.capabilities,
    )
    if not ok:
        raise HTTPException(status_code=403, detail="agent credential is revoked")
    return SimpleAck(ok=True, detail="status updated", server_time_epoch=time.time())


@router.get(
    "/tasks/next",
    tags=["Endpoint Agent"],
    summary="دریافت تسک بعدی برای اجرا",
    description=(
        "یک تسک در انتظار را اتمی برمی‌دارد (pending → dispatched). تسک‌های "
        "تشخیصی بدون امضا هستند؛ تسک‌های مدیریتی (admin_python_script و "
        "console_*) فقط داخل پاکت امضاشده (HMAC-SHA256) تحویل می‌شوند و عامل "
        "قبل از اجرا امضا، مقصد، انقضا و تکراری‌نبودن را بررسی می‌کند. اگر "
        "تسکی در انتظار نباشد، task برابر null است."
    ),
    responses=_responses(
        "تسک claimed یا null؛ پاکت امضاشده فقط برای انواع مدیریتی.",
        {
            "task": {
                "task_id": "task_5b1e0a9c77d2f103",
                "type": "inventory_collection",
                "created_at": "2026-10-28T12:40:00+00:00",
                "expires_at": "2026-10-28T12:50:00+00:00",
                "timeout_seconds": 120,
                "params": {},
            }
        },
        revoked=True,
    ),
)
def next_task(
    request: Request,
    control_only: bool = Query(default=False, description="فقط پیام لغو نشست؛ برای حفظ کنترل هنگام اجرای کار طولانی."),
    signing_key_id: str | None = Query(None, pattern=r"^(none|[0-9a-f]{16})$",
        description="نسخهٔ کلید دریافت‌شده توسط عامل؛ none یعنی تسک امضاشده قابل دریافت نیست."),
    poll_id: str | None = Query(None, pattern=r"^[0-9a-f]{32}$",
        description="شناسهٔ پایدار دریافت تسک؛ برای تکرار درخواست پس از قطع ارتباط."),
    prefer_diagnostic: bool = Query(False, description="اولویت موقت تسک‌های تشخیصی برای جلوگیری از گرسنگی صف."),
    accept_screenshot: bool = Query(True, description="فضای کافی عامل برای نتیجهٔ تصویر صفحه."),
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "این اعتبارنامه مخصوص Endpoint Agent است و در مسیرهای مدیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    supported = list(agent.get("capabilities") or [])
    message = task_service.dispatch_task(
        db, settings, agent, supported_types=supported, control_only=control_only,
        signing_key_id=signing_key_id, poll_id=poll_id, prefer_diagnostic=prefer_diagnostic,
        accept_screenshot=accept_screenshot,
    )
    return {"task": message, "server_time_epoch": time.time()}


@router.post(
    "/tasks/{task_id}/result",
    tags=["Endpoint Agent"],
    summary="ارسال نتیجه‌ی اجرای تسک",
    description=(
        "نتیجه‌ی هر تسک فقط یک‌بار پذیرفته می‌شود: تسک باید در وضعیت "
        "dispatched باشد و متعلق به همین عامل. ارسال دوباره همان نتیجه با 409 "
        "رد می‌شود تا اجرای تکراری یا پخش مجدد، نتیجه را دوباره ثبت نکند. "
        "اندازه‌ی result به سقف پیکربندی بریده می‌شود و برش، علامت‌گذاری می‌شود."
    ),
    responses={
        200: {
            "description": "وضعیت تسک پس از ثبت نتیجه؛ accepted=true یعنی ذخیره شد.",
            "content": {"application/json": {"examples": {"default": {"value": {
                "id": "task_5b1e0a9c77d2f103",
                "agent_id": "agt_9f2c41ba07c3",
                "type": "inventory_collection",
                "status": "succeeded",
                "accepted": True,
            }}}}},
        },
        401: _responses("", {}, revoked=True)[401],
        403: _responses("", {}, revoked=True)[403],
        404: {
            "description": "تسکی با این شناسه وجود ندارد.",
            "content": {"application/json": {"examples": {"default": {
                "value": {"detail": "task not found"}}}}},
        },
        409: {
            "description": "نتیجه قبلاً ثبت شده یا تسک دیگر در وضعیت dispatched نیست.",
            "content": {"application/json": {"examples": {"default": {
                "value": {"id": "task_5b1e0a9c77d2f103", "status": "succeeded",
                          "accepted": False,
                          "rejection_reason": "task status is 'succeeded'"}}}}},
        },
        422: _responses("", {})[422],
    },
)
def task_result(
    request: Request,
    body: TaskResultRequest,
    task_id: str = Path(description="شناسه‌ی تسک دریافتی از GET /tasks/next.",
                        examples=["task_5b1e0a9c77d2f103"]),
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <توکن عامل>` صادرشده هنگام ثبت‌نام. "
            "این اعتبارنامه مخصوص Endpoint Agent است و در مسیرهای مدیر پذیرفته نمی‌شود."
        ),
    ),
) -> dict[str, Any]:
    db, settings = _ctx(request)
    agent = _agent_or_error(request, authorization)
    try:
        prepared = task_service.prepare_agent_result(
            db, settings, agent=agent, task_id=task_id, ok=body.ok, result=body.result,
            error=body.error, result_id=body.result_id, duration_ms=body.duration_ms,
        )
        with db.transaction():
            updated = task_service.complete_task_from_agent(
                db, settings, agent=agent, task_id=task_id, prepared=prepared, result_id=body.result_id,
            )
            if updated.get("accepted") is False:
                return JSONResponse(status_code=409, content=updated)
            if not updated.get("duplicate") and updated.get("delivery_disposition") != "late":
                from netagent.services import console as console_service
                if updated.get("type", "").startswith("console"):
                    console_service.apply_agent_result(db, settings, task=updated, result=prepared.result)
                elif updated.get("type") == "admin_python_script":
                    db.record_audit(actor="agent", action="admin_script.completed", target=agent["id"],
                                    detail={"task_id": task_id, "ok": body.ok, "duration_ms": body.duration_ms})
            if body.result_id and not updated.get("duplicate"):
                db.record_audit(actor="agent", action="task.result_received", target=agent["id"],
                                detail={"task_id": task_id, "result_id": body.result_id,
                                        "disposition": updated.get("delivery_disposition")})
        if body.result_id:
            return {key: updated[key] for key in ("id", "type", "status", "accepted", "duplicate", "ack", "delivery_disposition") if key in updated}
        return updated
    except task_service.TaskError as exc:
        message = str(exc)
        status = (404 if "not found" in message else 403 if "another agent" in message
                  else 409 if "idempotency conflict" in message else 503 if "storage is at capacity" in message else 400)
        raise HTTPException(status_code=status, detail=message,
                            headers={"Retry-After": "30"} if status == 503 else None) from exc
