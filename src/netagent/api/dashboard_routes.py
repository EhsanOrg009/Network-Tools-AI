"""Dashboard API (v1): aggregate views for the Persian RTL admin dashboard.

Everything here is administrator-only (same ``ADMIN_API_TOKEN`` as the rest
of the admin plane) and read-only — decision-making operations stay in
``/api/admin/v1`` so audit semantics live in one place. The frontend never
touches the database directly; these endpoints exist only because the SPA
needs bundled/aggregated numbers (overview page, trends) that no existing
endpoint returns in one round-trip.
"""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil
import time
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Path as ApiPath, Query, Request
from fastapi.responses import JSONResponse

from netagent.api.admin_routes import _ctx, _guard
from netagent.config import Settings
from netagent.database import Database

router = APIRouter(prefix="/api/dashboard/v1", tags=["داشبورد مدیریتی"])


def _unauthorized(detail: str, status: int) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


_ERR_503 = {"value": {"detail": "API مدیر غیرفعال است؛ ADMIN_API_TOKEN تنظیم نشده است."}}
_ERR_401 = {"value": {"detail": "توکن مدیر نامعتبر یا ارسال‌نشده است (Bearer)."}}


def _responses(description: str, example: Any) -> dict[int, Any]:
    return {
        200: {
            "description": description,
            "content": {"application/json": {"examples": {"default": {"value": example}}}},
        },
        422: {
            "description": "ورودی نامعتبر است؛ جلوه‌ها بر شرح خطا در `detail` می‌دهد.",
            "content": {"application/json": {"examples": {"validation": {
                "value": {"detail": [
                    {"type": "string_type", "loc": ["header", "authorization"],
                     "msg": "Input should be a valid string"}
                ]}}}}},
        },
        401: {"description": "توکن مدیر لازم است (Bearer ADMIN_API_TOKEN).",
              "content": {"application/json": {"examples": _ERR_401}}},
        503: {"description": "API مدیر غیرفعال است.",
              "content": {"application/json": {"examples": _ERR_503}}},
    }


def _compute_security_score(
    by_state: dict[str, int],
    pending_total: int,
    alerts_by_sev: list[dict[str, Any]],
    settings: Settings,
) -> dict[str, Any]:
    score = 100
    factors: list[str] = []

    stale = by_state.get("stale", 0)
    if stale > 0:
        penalty = min(20, stale * 5)
        score -= penalty
        factors.append(f"{stale} عامل بدون ضربان حیات (-{penalty})")

    if pending_total > 0:
        penalty = min(10, pending_total * 2)
        score -= penalty
        factors.append(f"{pending_total} دستگاه جدید در انتظار تأیید ورود (-{penalty})")

    sev1 = sum(item["count"] for item in alerts_by_sev if item.get("severity") == 1)
    sev2 = sum(item["count"] for item in alerts_by_sev if item.get("severity") == 2)
    if sev1 > 0:
        penalty = min(35, sev1 * 7)
        score -= penalty
        factors.append(f"{sev1} هشدار با اولویت بحرانی (Severity 1) (-{penalty})")
    if sev2 > 0:
        penalty = min(20, sev2 * 2)
        score -= penalty
        factors.append(f"{sev2} هشدار با اولویت بالا (Severity 2) (-{penalty})")

    eve_path = Path(settings.suricata_eve_path)
    if not (eve_path.exists() and os.access(eve_path, os.R_OK)):
        score -= 15
        factors.append("فایل لاگ Suricata مستقیماً در دسترس نیست (-15)")

    score = max(0, min(100, score))
    if score >= 90:
        level = "عالی"
        tone = "ok"
    elif score >= 75:
        level = "پایدار"
        tone = "accent"
    elif score >= 50:
        level = "نیازمند پایش"
        tone = "warn"
    else:
        level = "بحرانی"
        tone = "danger"

    if not factors:
        factors.append("همه شاخص‌های امنیتی و ارتباطات در وضعیت مطلوب هستند")

    return {
        "score": score,
        "level": level,
        "tone": tone,
        "factors": factors,
    }


def _compute_system_telemetry(settings: Settings) -> dict[str, Any]:
    disk_info: dict[str, Any] = {"total_gb": 0.0, "free_gb": 0.0, "percent_used": 0.0}
    try:
        total, used, free = shutil.disk_usage(settings.database_path.parent)
        disk_info = {
            "total_gb": round(total / (1024 ** 3), 1),
            "free_gb": round(free / (1024 ** 3), 1),
            "used_gb": round(used / (1024 ** 3), 1),
            "percent_used": round((used / total) * 100, 1),
        }
    except Exception:
        pass

    db_size_mb = 0.0
    try:
        if settings.database_path.exists():
            db_size_mb = round(settings.database_path.stat().st_size / (1024 * 1024), 2)
    except Exception:
        pass

    suricata_info: dict[str, Any] = {"exists": False, "size_mb": 0.0, "readable": False}
    try:
        eve_path = Path(settings.suricata_eve_path)
        if eve_path.exists():
            suricata_info = {
                "exists": True,
                "readable": os.access(eve_path, os.R_OK),
                "size_mb": round(eve_path.stat().st_size / (1024 * 1024), 2),
            }
    except Exception:
        pass

    rss_mb = 0.0
    try:
        import resource
        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = round(rss_kb / 1024, 1)
    except Exception:
        pass

    return {
        "platform": f"{platform.system()} {platform.release()}",
        "python_version": platform.python_version(),
        "memory_rss_mb": rss_mb,
        "disk": disk_info,
        "db_size_mb": db_size_mb,
        "suricata": suricata_info,
    }


@router.get(
    "/overview",
    summary="آمار کلی سامانه برای صفحه‌ی نمای کلی داشبورد",
    description=(
        "همه‌ی شمارنده‌های صفحه‌ی نمای کلی در **یک** پاسخ: وضعیت عوامل "
        "(active/stale/revoked)، درخواست‌های ثبت‌نامِ در انتظار تأیید، میزبان‌های "
        "شناسایی‌شده، رویدادها و هشدارهای Suricata (جمع و تفکیک شدت)، تسک‌های "
        "در صف، نشست‌های فعال کنسول، روند ۷ روزه‌ی فعالیت و آخرین رکوردهای "
        "حسابرسی. همگی مستقیم از پایگاه‌داده — بدون داده‌ی Mock."
    ),
    responses=_responses(
        "آمار تجمیعی سامانه.",
        {
            "agents": {"total": 12, "active": 9, "stale": 2, "revoked": 1,
                       "pending_approval": 3},
            "hosts": 240,
            "events": "۱۲هزار…",
            "alerts": {"total": 37, "last_24h": 5, "by_severity": [
                {"severity": 2, "count": 4}, {"severity": 3, "count": 1}]},
            "tasks": {"pending": 1},
            "investigations": {"total": 8, "running": 1},
            "console_sessions_active": 1,
            "trend_7d": [{"date": "2026-10-30", "events": 1200, "alerts": 3,
                          "audit": 12}],
            "recent_audit": [{"at": "…", "actor": "net-admin",
                              "action": "enrollment_request.approve",
                              "target": "req_…", "outcome": "ok"}],
            "generated_at": "2026-10-31T12:00:00+00:00",
        },
    ),
    )
def overview(
    request: Request,
    authorization: str | None = Header(
        default=None,
        description=(
            "هدر `Authorization: Bearer <ADMIN_API_TOKEN>`. "
            "توکن مدیر از متغیر محیطی `ADMIN_API_TOKEN` می‌آید."
        ),
    ),
    x_admin_actor: str | None = Header(
        default=None,
        description=(
            "هدر اختیاری `X-Admin-Actor`: برچسب مدیر در حسابرسی."
        ),
    ),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    db, settings = _ctx(request)

    day_epoch = time.time() - 86400
    stats = db.dashboard_counts(day_epoch)
    by_state = db.agent_status_counts(stale_before_epoch=settings.agent_stale_threshold_epoch())
    inv_counts = db.investigation_status_counts()
    pending_requests, pending_total = db.list_enrollment_requests(status="PENDING_APPROVAL", limit=5)
    recent_audit = db.dashboard_recent_audit(limit=12)
    alerts_by_sev = db.alert_severity_counts()
    sec_score = _compute_security_score(by_state, int(pending_total), alerts_by_sev, settings)
    telemetry = _compute_system_telemetry(settings)

    return {
        "agents": {
            **by_state,
            "pending_approval": int(pending_total),
            "pending_requests": pending_requests[:5],
        },
        "hosts": stats["hosts"],
        "events": {"total": stats["events"], "last_24h": stats["events_24h"]},
        "alerts": {
            "total": stats["alerts"],
            "last_24h": stats["alerts_24h"],
            "by_severity": alerts_by_sev,
        },
        "tasks": {"pending": stats.get("pending_tasks")},
        "investigations": inv_counts,
        "console_sessions_active": db.count_active_console_sessions(),
        "trend_7d": db.daily_activity_counts(days=7),
        "recent_audit": recent_audit,
        "security_score": sec_score,
        "telemetry": telemetry,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
    }


@router.get(
    "/export-report",
    summary="دریافت خروجی گزارش جامع وضعیت شبکه (JSON)",
    description=(
        "تولید خلاصه متنی و ساختاریافته از آخرین وضعیت شبکه، عامل‌ها، هشدارها و "
        "لاگ‌های حسابرسی برای گزارش‌گیری و مستندسازی مدیران شبکه."
    ),
    responses=_responses("گزارش جامع وضعیت سامانه.", {"title": "گزارش جامع NetAgent"}),
)
def export_report(
    request: Request,
    authorization: str | None = Header(default=None, description="هدر Authorization: Bearer <ADMIN_API_TOKEN>"),
    x_admin_actor: str | None = Header(default=None, description="برچسب مدیر"),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    db, settings = _ctx(request)

    day_epoch = time.time() - 86400
    stats = db.dashboard_counts(day_epoch)
    by_state = db.agent_status_counts(stale_before_epoch=settings.agent_stale_threshold_epoch())
    pending_total = db.count_enrollment_requests(status="PENDING_APPROVAL")
    inv_counts = db.investigation_status_counts()
    alerts_by_sev = db.alert_severity_counts()
    recent_audit = db.dashboard_recent_audit(limit=30)
    sec_score = _compute_security_score(by_state, int(pending_total), alerts_by_sev, settings)
    telemetry = _compute_system_telemetry(settings)

    return {
        "title": "گزارش جامع وضعیت سامانه و شبکه NetAgent",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
        "generated_by": x_admin_actor or "net-admin",
        "security_posture": sec_score,
        "telemetry": telemetry,
        "summary": {
            "agents": {**by_state, "pending_approval": int(pending_total)},
            "hosts": stats["hosts"],
            "events_total": stats["events"],
            "events_last_24h": stats["events_24h"],
            "alerts_total": stats["alerts"],
            "alerts_last_24h": stats["alerts_24h"],
            "alerts_by_severity": alerts_by_sev,
            "investigations": inv_counts,
            "console_sessions_active": db.count_active_console_sessions(),
        },
        "recent_audit": [
            {k: r.get(k) for k in ("at", "actor", "action", "target", "outcome")}
            for r in recent_audit
        ],
    }


@router.get(
    "/healthz",
    summary="بررسی در دسترس‌بودن مسیر داشبورد (همراه با توکن)",
    description=(
        "پاسخ سبک برای صفحه‌ی داشبورد تا «اتصال زنده» را تشخیص دهد: اگر این "
        "اندپوینت با توکن مدیر پاسخ دهد، بقیه‌ی داده‌ها هم در دسترس‌اند."
    ),
    responses=_responses("در دسترس است.", {"ok": True, "now": "2026-10-31T12:00:00+00:00"}),
    )
def healthz(
    request: Request,
    authorization: str | None = Header(
        default=None,
        description="هدر `Authorization: Bearer <ADMIN_API_TOKEN>`.",
    ),
    x_admin_actor: str | None = Header(default=None, description="برچسب مدیر."),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    return {"ok": True, "now": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())}


# Non-secret, non-credential fields exposed for the dashboard Settings page.
# Tokens, keys, hashes and paths that could contain secrets are NEVER listed.
_SETTINGS_WHITELIST = (
    "app_host", "app_port",
    "monitor_cidrs", "authorized_targets", "monitor_interface",
    "enable_monitor", "monitor_interval_seconds",
    "suricata_eve_path",
    "llm_enabled", "llm_base_url", "llm_model", "llm_provider",
    "llm_timeout_seconds", "llm_first_content_timeout_seconds", "llm_connect_timeout_seconds", "llm_timeout_cooldown_seconds",
    "llm_max_output_tokens", "llm_max_input_chars", "llm_structured_outputs",
    "ai_analysis_enabled", "ai_analysis_backlog_limit", "ai_analysis_intake_limit", "ai_analysis_batch_size",
    "job_workers", "job_queue_size", "job_queue_wait_seconds", "job_timeout_seconds",
    "allow_auto_registration", "enrollment_request_ttl_minutes",
    "max_pending_enrollment_requests", "registration_rate_limit_per_hour",
    "agent_heartbeat_interval_seconds", "agent_heartbeat_timeout_seconds",
    "agent_inventory_interval_seconds", "agent_max_task_result_bytes",
    "allow_admin_python_exec", "allow_admin_python_console",
    "admin_script_max_bytes", "admin_script_max_runtime_seconds",
    "console_session_ttl_seconds", "console_idle_timeout_seconds",
    "console_command_timeout_seconds", "console_max_code_bytes",
    "console_max_output_bytes", "console_max_pending_commands",
    "auto_discovery_enabled", "discovery_excluded_cidrs",
    "discovery_excluded_interfaces", "auto_discovery_max_addresses",
    "auto_discovery_min_reporters",
    "ping_count", "ping_timeout_seconds", "allowed_tcp_ports",
)


@router.get(
    "/settings",
    summary="نمای فقط‌خواندنی تنظیمات غیر‌فاش (برای صفحه‌ی تنظیمات داشبورد)",
    description=(
        "فقط فیلدهای غیر‌حساس پیکربندی را برمی‌گرداند؛ توکن‌ها، کلیدها و مقادیر "
        "فاش هرگز در این پاسخ نمی‌آیند. تغییر پیکربندی از این مسیر هم انجام "
        "نمی‌شود — منبع حقیقت متغیرهای محیطی هسته است."
    ),
    responses=_responses(
        "پیکربندی غیر‌حساس سامانه.",
        {"app_host": "127.0.0.1", "app_port": 8000,
         "allow_auto_registration": True, "registration_rate_limit_per_hour": 30},
    ),
)
def dashboard_settings(
    request: Request,
    authorization: str | None = Header(
        default=None,
        description="هدر `Authorization: Bearer <ADMIN_API_TOKEN>`.",
    ),
    x_admin_actor: str | None = Header(default=None, description="برچسب مدیر."),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    _, settings = _ctx(request)
    out: dict[str, Any] = {}
    for key in _SETTINGS_WHITELIST:
        value = getattr(settings, key, None)
        if value is None:
            continue
        if key == "llm_base_url":
            value = settings.public_llm_url()
        out[key] = str(value) if not isinstance(value, (str, int, float, bool)) else value
    return out


@router.get(
    "/event-stats",
    summary="آمار تفصیلی و تداوم‌یافته رویدادها، هشدارها و فعالیت هوش مصنوعی",
    description=(
        "نمای تجمیعی و دقیق از تعداد کل رویدادها برحسب نوع، هشدارهای امنیتی برحسب "
        "امضا و شدت، آمار پایدار موارد تکراری ردشده (duplicates_skipped) و شاخص‌های "
        "واقعی مصرف مدل و صف تحلیل AI بدون داده‌های ساختگی."
    ),
    responses=_responses(
        "آمار تفصیلی رویدادها و هوش مصنوعی.",
        {
            "events": {"total": 100, "last_24h": 50, "by_type": {"alert": 10, "dns": 90}},
            "alerts": {"total": 10, "last_24h": 5, "by_severity": {1: 2, 2: 8}},
            "ingestion": {"lifetime_duplicates_skipped": 5, "recent_hourly": []},
        },
    ),
)
def event_stats(
    request: Request,
    authorization: str | None = Header(
        default=None,
        description="هدر `Authorization: Bearer <ADMIN_API_TOKEN>`.",
    ),
    x_admin_actor: str | None = Header(default=None, description="برچسب مدیر."),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    db, settings = _ctx(request)
    return db.get_event_observability_stats(max_attempts=settings.ai_analysis_max_attempts)


@router.get(
    "/agents/{agent_id}/performance",
    summary="پایش عملکرد سیستم و رابط‌های یک عامل",
    description=(
        "نمای فقط‌خواندنی آخرین متریک‌ها، سلامت جمع‌آورنده‌ها و تاریخچهٔ CPU، RAM/Swap، "
        "دیسک و رابط شبکه از MetricStore موجود. بازه حداکثر هفت روز و تعداد نقاط محدود است؛ "
        "نرخ‌ها از شمارنده‌های معتبر و زمان monotonic محاسبه می‌شوند. دادهٔ ناموجود NULL می‌ماند."
    ),
    responses={
        **_responses("وضعیت عملکرد و تاریخچهٔ محدود عامل.", {
            "agent_id": "agent-example", "agent_status": "active", "freshness": "fresh",
            "last_collected_at": "2026-11-25T08:00:00+00:00",
            "summary": {"cpu_utilization_percent": 35.5, "memory_used_percent": 60, "swap_used_percent": None},
            "summary_metrics": {"cpu_utilization_percent": {"value_numeric": 35.5, "status": "available", "unit": "percent"}},
            "cpu": {"cores": [], "history": []}, "memory": {"history": []},
            "filesystems": [], "disks": [], "interfaces": [], "configured_services": [], "services": [], "sensors": [],
            "collector_statuses": {}, "truncated": False,
        }),
        404: {"description": "عامل ثبت‌شده پیدا نشد.", "content": {"application/json": {"examples": {
            "default": {"value": {"detail": "عامل پیدا نشد."}}}}}},
    },
)
def agent_performance(
    request: Request,
    agent_id: str = ApiPath(..., min_length=1, max_length=128, description="شناسهٔ عامل ثبت‌شده برای پایش عملکرد."),
    hours: int = Query(24, ge=1, le=720, description="بازهٔ تاریخچه بر حسب ساعت؛ ۱ تا ۱۶۸ یا ۷۲۰ ساعت."),
    points: int = Query(240, ge=2, le=1000, description="حداکثر نقاط هر تاریخچه؛ آخرین مشاهده در هر بازهٔ زمانی."),
    include_history: bool = Query(True, description="برای تازه‌سازی فقط مقادیر جاری، false بفرستید."),
    scope: Literal["all", "traffic"] = Query("all", description="نمای ترافیک فقط شمارنده‌ها و تاریخچهٔ رابط شبکه را بازمی‌گرداند."),
    interface_resource: str | None = Query(None, min_length=1, max_length=256, description="شناسهٔ رابط همین عامل برای نمودار؛ پیش‌فرض اولین رابط موجود."),
    disk_resource: str | None = Query(None, min_length=1, max_length=256, description="شناسهٔ دیسک همین عامل برای نمودار؛ پیش‌فرض اولین دیسک موجود."),
    authorization: str | None = Header(default=None, description="هدر Authorization: Bearer <ADMIN_API_TOKEN>."),
    x_admin_actor: str | None = Header(default=None, description="برچسب مدیر."),
) -> dict[str, Any]:
    _guard(request, authorization, x_admin_actor)
    db, settings = _ctx(request)
    from netagent.services.metric_store import SqliteMetricStore
    from netagent.services.telemetry import build_agent_telemetry_bundle
    store = getattr(request.app.state, "metric_store", None) or SqliteMetricStore(db)
    if scope == "traffic" and disk_resource is not None:
        raise HTTPException(status_code=422, detail="نمای ترافیک شامل متریک دیسک نیست.")
    try:
        result = build_agent_telemetry_bundle(db, store, settings, agent_id, hours=hours, points=points,
                                             include_history=include_history,
                                             interface_resource=interface_resource, disk_resource=disk_resource,
                                             traffic_only=scope == "traffic")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="عامل پیدا نشد.")
    return result
