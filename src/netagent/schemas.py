"""Pydantic schemas for events, alerts, tool calls, and LLM decisions.

Untrusted network data (hostnames, DNS names, log strings) is always treated
as plain *data*: it is validated as strings, never executed, and extra/unknown
fields coming from the LLM are ignored.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, StrictBool, field_validator

SAFE_HOST_PATTERN = r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,250}[A-Za-z0-9])?$"


# ---------------------------------------------------------------------------
# Collector output
# ---------------------------------------------------------------------------


class ParsedEvent(BaseModel):
    """Normalized subset of a Suricata EVE record (plus the raw payload)."""

    ts: str | None = None
    ts_epoch: float | None = None
    event_type: str | None = None
    flow_id: int | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    proto: str | None = None
    app_proto: str | None = None
    ingress: str | None = None
    alert: dict[str, Any] | None = None
    payload: dict[str, Any]

    @field_validator("flow_id", "src_port", "dest_port", mode="before")
    @classmethod
    def _coerce_int(cls, v: Any, info) -> int | None:
        if v in (None, ""):
            return None
        try:
            number = int(v) if isinstance(v, (int, str)) and not isinstance(v, bool) else -1
            maximum = 2**63 - 1 if info.field_name == "flow_id" else 65535
            return number if 0 <= number <= maximum else None
        except (TypeError, ValueError, OverflowError):
            return None


# ---------------------------------------------------------------------------
# API request bodies
# ---------------------------------------------------------------------------


class InvestigationRequest(BaseModel):
    """بدنه‌ی درخواست بررسی هوشمند.

    حداقل یکی از ``target_ip`` یا ``alert_id`` لازم است؛ در غیر این صورت
    پاسخ ``422`` برمی‌گردد.
    """

    target_ip: str | None = Field(
        default=None,
        description=(
            "IP میزبان هدف (IPv4 یا IPv6). باید داخل محدوده‌ی مجاز "
            "(MONITOR_CIDRS + AUTHORIZED_TARGETS) باشد؛ در غیر این صورت "
            "پاسخ 403. نمونه: 192.168.1.10"
        ),
        examples=["192.168.1.10"],
    )
    alert_id: int | None = Field(
        default=None,
        description=(
            "شناسه‌ی هشدار Suricata برای تمرکز بررسی روی همان رخداد "
            "(اختیاری؛ جایگزین target_ip)."
        ),
        examples=[12],
    )
    question: str | None = Field(
        default=None,
        max_length=2000,
        description="پرسش فارسی کاربر که به مدل محلی داده می‌شود (اختیاری؛ حداکثر 2000 نویسه).",
        examples=["چرا این میزبان به ping پاسخ نمی‌دهد؟"],
    )
    run_ping: bool = Field(
        default=False,
        description="اگر true باشد، یک ping محدود (تعداد PING_COUNT) روی هدف اجرا می‌شود.",
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "target_ip": "192.168.1.10",
                    "alert_id": None,
                    "question": "چرا این میزبان به ping پاسخ نمی‌دهد؟",
                    "run_ping": True,
                }
            ]
        }
    }


class ScanRequest(BaseModel):
    """بدنه‌ی درخواست کشف میزبان روی یک محدوده‌ی مجاز."""

    tool: Literal["nmap", "arp_scan"] = Field(
        description=(
            "ابزار کشف: ‏nmap‏ (بدون دسترسی ویژه) یا arp_scan‏ "
            "(نیازمند دسترسی raw-socket؛ در نبود آن خطای ساختاریافته برمی‌گردد)."
        ),
        examples=["nmap"],
    )
    target: str = Field(
        description=(
            "هدف اسکن: یک IP یا CIDR. باید داخل محدوده‌ی مجاز پیکربندی‌شده "
            "باشد؛ در غیر این صورت پاسخ 403. نمونه: 192.168.1.0/24"
        ),
        examples=["192.168.1.0/24"],
    )

    model_config = {
        "json_schema_extra": {
            "examples": [{"tool": "nmap", "target": "192.168.1.0/24"}]
        }
    }


# ---------------------------------------------------------------------------
# LLM decision protocol (JSON-mode; no native tool calling assumed)
# ---------------------------------------------------------------------------


class ToolRequest(BaseModel):
    """A tool invocation requested by the model.

    Unknown fields are ignored, extra keys never reach the subprocess layer.
    """

    model_config = {"extra": "ignore"}

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class AgentDecision(BaseModel):
    """Model asks to run one predefined tool."""

    model_config = {"extra": "ignore"}

    thought: str = ""
    action: ToolRequest


class Confidence(BaseModel):
    model_config = {"extra": "ignore"}

    level: Literal["low", "medium", "high", "unknown"] = "unknown"
    explanation: str = ""


class AgentReport(BaseModel):
    """Final Persian report produced by the model (or the fallback builder).

    Sections follow the admin-report contract; the orchestrator auto-fills
    ``tests_run`` from actually executed tool calls.
    """

    model_config = {"extra": "ignore"}

    summary: str = ""
    host_status: str = ""
    identification: list[str] = Field(default_factory=list)
    os_fingerprint: str = ""
    services: list[str] = Field(default_factory=list)
    observed_facts: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    related_alerts: list[str] = Field(default_factory=list)
    tests_run: list[str] = Field(default_factory=list)
    possible_explanations: list[str] = Field(default_factory=list)
    confidence: Confidence = Field(default_factory=Confidence)
    unknowns: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class AgentFinal(BaseModel):
    """Model produces the final report and stops."""

    model_config = {"extra": "ignore"}

    final: Literal[True]
    report: AgentReport


# ---------------------------------------------------------------------------
# Tool results
# ---------------------------------------------------------------------------


class ToolResult(BaseModel):
    ok: bool
    tool: str
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


# ---------------------------------------------------------------------------
# Endpoint agent API (v3)
# ---------------------------------------------------------------------------

# Diagnostic task types an agent can execute; the admin-only types
# (admin_python_script / console_*) live in ADMIN_TASK_TYPES and never reach
# the AI tool registry.
DIAGNOSTIC_TASK_TYPES = (
    "inventory_collection",
    "connectivity_diagnostic",
    "service_inventory",
    "network_configuration",
    "approved_network_diagnostic",
)
ADMIN_TASK_TYPES = (
    "admin_python_script",
    "console_session",
    "console_command",
    "console_terminate",
    "screen_capture",
)
KNOWN_TASK_TYPES = DIAGNOSTIC_TASK_TYPES + ADMIN_TASK_TYPES


class EndpointPlatformInfo(BaseModel):
    """اطلاعات پلتفرم گزارش‌شده توسط عامل نقطه‌پایان."""

    model_config = {"extra": "ignore"}

    os_family: str | None = Field(default=None, description="خانواده‌ی سیستم‌عامل (Windows یا Linux).")
    os_name: str | None = Field(default=None, description="نام سیستم‌عامل گزارش‌شده توسط خود دستگاه.")
    os_version: str | None = Field(default=None, description="نسخه‌ی سیستم‌عامل.")
    kernel: str | None = Field(default=None, description="نسخه‌ی کرنل یا build سیستم.")
    arch: str | None = Field(default=None, description="معماری پردازنده مثل x86_64 یا AMD64.")


class InterfaceObservation(BaseModel):
    """مشاهده‌ی یک رابط شبکه از دید خود نقطه‌پایان."""

    model_config = {"extra": "ignore"}

    name: str = Field(description="نام رابط مثل eth0 یا Ethernet 2 (بدون فرض نام خاص).")
    status: str | None = Field(default=None, description="وضعیت رابط: up یا down یا unknown.")
    mac: str | None = Field(default=None, description="آدرس MAC رابط در صورت وجود.")
    ifindex: int | None = Field(default=None, ge=1, le=2**32-1, description="شناسه عددی رابط در سیستم‌عامل؛ مستقل از آدرس IP.")
    interface_guid: str | None = Field(default=None, max_length=64, description="شناسه رابط Windows، در صورت ارائهٔ سیستم‌عامل.")
    ipv4: list[str] = Field(default_factory=list, description="آدرس‌های IPv4 با پیشوند مثل 192.168.1.10/24.")
    ipv6: list[str] = Field(default_factory=list, description="آدرس‌های IPv6 با پیشوند.")
    connected_networks: list[str] = Field(
        default_factory=list,
        description="شبکه‌های مستقیماً متصل به‌صورت CIDR مثل 192.168.1.0/24.",
    )
    gateway: str | None = Field(default=None, description="گیت‌وی پیش‌فرض این رابط در صورت شناخت.")
    classification: str | None = Field(
        default=None,
        description="طبقه‌بندی حدسی: physical یا virtual یا loopback یا vpn یا link_local یا unknown.",
    )
    dns_servers: list[str] = Field(default_factory=list, description="سرورهای DNS مشاهده‌شده روی این رابط.")


class EnrollRequest(BaseModel):
    """درخواست ثبت‌نام (enrollment) عامل نقطه‌پایان."""

    model_config = {"extra": "ignore"}

    enrollment_token: str = Field(description="توکن یک‌بارمصرف صادرشده توسط مدیر شبکه.", examples=["enr_..."])
    hostname: str | None = Field(default=None, max_length=255, description="نام میزبان دستگاه.")
    platform: EndpointPlatformInfo = Field(default_factory=EndpointPlatformInfo)
    agent_version: str | None = Field(default=None, max_length=32, description="نسخه‌ی اسکریپت عامل.")
    capabilities: list[str] = Field(
        default_factory=list,
        description="قابلیت‌های اعلامی مثل inventory یا connectivity_diagnostic یا console.",
    )
    claimed_ips: list[str] = Field(default_factory=list, description="IPهای فعلی دستگاه.")


class EnrollResponse(BaseModel):
    agent_id: str = Field(description="شناسه‌ی پایدار عامل؛ در فایل وضعیت محلی ذخیره شود.")
    agent_token: str = Field(description="اعتبارنامه‌ی اختصاصی عامل؛ فقط یک‌بار نمایش داده می‌شود.")
    server_time_epoch: float
    heartbeat_interval_seconds: int
    inventory_interval_seconds: int
    max_task_result_bytes: int


class HeartbeatRequest(BaseModel):
    model_config = {"extra": "ignore"}

    claimed_ips: list[str] | None = Field(default=None, description="IPهای فعلی؛ تغییرها را به‌روزرسانی می‌کند.")
    agent_version: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    platform: EndpointPlatformInfo | None = None
    capabilities: list[str] | None = Field(default=None, description="به‌روزرسانی فهرست قابلیت‌ها (اختیاری).")


class HeartbeatResponse(BaseModel):
    accepted: bool
    agent_status: str = Field(description="وضعیت ثبت‌شده: active یا stale یا revoked.")
    server_time_epoch: float
    heartbeat_interval_seconds: int
    inventory_due: bool = Field(description="اگر true باشد عامل باید inventory بفرستد.")
    max_task_result_bytes: int


class InventoryRequest(BaseModel):
    """بار کامل فهرست‌برداری (inventory) نقطه‌پایان."""

    model_config = {"extra": "ignore"}

    delivery_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,128}$")
    collected_at_epoch: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    hostname: str | None = Field(default=None, max_length=255)
    platform: EndpointPlatformInfo = Field(default_factory=EndpointPlatformInfo)
    boot_time_epoch: float | None = Field(default=None, description="زمان بوت دستگاه در صورت دسترس‌پذیری.")
    uptime_seconds: float | None = Field(default=None, description="آپ‌تایم در صورت دسترس‌پذیری.")
    interfaces: list[InterfaceObservation] = Field(default_factory=list)
    collectors_status: list[dict[str, Any]] = Field(
        default_factory=list,
        description="وضعیت هر جمع‌آورنده: نام، وضعیت ok/unavailable و پیام خطا در صورت وجود.",
    )
    optional_stats: dict[str, Any] | None = Field(
        default=None, description="آمار اختیاری (حافظه و …)؛ در نبود دسترسی خالی می‌ماند."
    )
    errors: list[str] = Field(default_factory=list, description="خطاهای غیرمهلک جمع‌آوری.")
    monitored_services: list[str] = Field(default_factory=list, max_length=32, description="allowlist صریح محلی سرویس‌ها برای پایش خواندنی.")

    @field_validator("monitored_services")
    @classmethod
    def validate_monitored_services(cls, value):
        from netagent.services.endpoint_catalog import configured_services
        return configured_services(value)


class SimpleAck(BaseModel):
    ok: bool
    detail: str | None = None
    server_time_epoch: float


class TaskParams(BaseModel):
    model_config = {"extra": "ignore"}


class TaskResultRequest(BaseModel):
    """نتیجه‌ی اجرای یک تسک از سوی عامل."""

    model_config = {"extra": "ignore"}

    result_id: str | None = Field(default=None, min_length=16, max_length=128, pattern=r"^[A-Za-z0-9_-]+$",
                                  description="شناسهٔ پایدار نتیجه برای ارسال مجدد بدون ثبت تکراری.")

    ok: bool = Field(description="موفق بودن اجرا؛ خطاهای ساختاریافته در result هم می‌آیند.")
    result: dict[str, Any] | None = Field(default=None, description="نتیجه‌ی ساختاریافته (محدود به سقف بایت).")
    error: str | None = Field(default=None, max_length=1000)
    duration_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    started_at_epoch: float | None = None
    finished_at_epoch: float | None = None


# ---------------------------------------------------------------------------
# Administrator API (v3) — request models
# ---------------------------------------------------------------------------


class EnrollmentTokenCreate(BaseModel):
    ttl_minutes: int = Field(default=60, ge=1, le=1440, description="اعتبار توکن به دقیقه (پیش‌فرض 60).")


class DiagnosticTaskCreate(BaseModel):
    """ایجاد تسک تشخیصی برای یک عامل (بدون اجرای کد دلخواه)."""

    agent_id: str = Field(description="شناسه‌ی عامل هدف.", examples=["agt_..."])
    type: str = Field(
        description="نوع تسک تشخیصی؛ یکی از: " + ", ".join(DIAGNOSTIC_TASK_TYPES),
        examples=["inventory_collection"],
    )
    params: dict[str, Any] = Field(default_factory=dict, description="پارامترهای اعتبارسنجی‌شده در سمت عامل.")
    priority: int = Field(default=5, ge=1, le=9, description="عدد کوچک‌تر = اولویت بالاتر (پیش‌فرض 5).")
    timeout_seconds: int | None = Field(default=None, ge=5, le=3600, description="سقف زمان اجرا؛ پیش‌فرض پیکربندی سرور.")
    ttl_seconds: int | None = Field(default=None, ge=10, le=86400, description="عمر تسک؛ پس از آن expired می‌شود.")


class AdminScriptCreate(BaseModel):
    """ارسال اسکریپت پایتون برای اجرای مدیریتی روی یک عامل ثبت‌شده."""

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "agent_id": "agt_xxxxxxxxxxxx",
                    "code": "import platform; print(platform.node())",
                    "timeout_seconds": 30,
                }
            ]
        }
    }

    agent_id: str = Field(description="عامل هدف؛ باید فعال و دارای قابلیت admin_exec باشد.")
    code: str = Field(
        min_length=1,
        description="کد پایتون برای اجرای ایزوله در زیرفرآیند عامل؛ نیازمند فعال بودن قابلیت در سرور و عامل.",
    )
    timeout_seconds: int | None = Field(default=None, ge=5, le=3600, description="سقف اجرا؛ پیش‌فرض پیکربندی سرور.")
    note: str | None = Field(default=None, max_length=500, description="یادداشت اختیاری برای حسابرسی.")


class ConsoleSessionCreate(BaseModel):
    agent_id: str | None = Field(
        default=None,
        description=(
            "عامل هدف نشست ترمینال (داخل مسیر هم می‌آید؛ در صورت ارسال باید با "
            "مسیر یکسان باشد)."
        ),
        examples=["agt_xxxxxxxxxxxx"],
    )
    ttl_seconds: int | None = Field(
        default=None, ge=60, le=4 * 3600, description="عمر نشست؛ پیش‌فرض پیکربندی سرور."
    )


class ConsoleCommandCreate(BaseModel):
    model_config = {
        "json_schema_extra": {
            "examples": [
                {"code": "import socket; socket.gethostname()"},
            ]
        }
    }

    code: str = Field(min_length=1, description="کد پایتون برای اجرای ترتیبی در نشست؛ state بین دستورها حفظ می‌شود.")


# ---------------------------------------------------------------------------
# Automatic registration with administrator approval (v4)
# ---------------------------------------------------------------------------

_REQUEST_ID_RE = r"^[a-f0-9]{16,64}$"


class RegistrationRequest(BaseModel):
    """معرفی خودکار عامل بدون توکن؛ درخواست در وضعیت PENDING_APPROVAL ذخیره می‌شود."""

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "request_id": "9f2c41ba07c34d5e8a1b2c3d4e5f6071",
                    "identity_key_hash": "3d1e…" ,
                    "hostname": "workstation-15",
                    "platform": {"os_family": "Windows", "os_name": "Windows 11 Pro",
                                 "os_version": "10.0.22631", "kernel": "…", "arch": "AMD64"},
                    "agent_version": "1.0.0",
                    "claimed_ips": ["192.168.1.51"],
                    "mac": "d8:96:95:11:22:33",
                    "gateway": "192.168.1.1",
                }
            ]
        }
    }

    request_id: str = Field(
        pattern=_REQUEST_ID_RE,
        description="شناسه‌ی یکتای درخواست که خود عامل تولید می‌کند (hex 16-64 نویسه).",
    )
    identity_key_hash: str = Field(
        min_length=64, max_length=64,
        description="SHA-256 hex کلید هویت تصادفیِ محلی عامل؛ کلید اصلی هرگز به سرور ارسال نمی‌شود.",
    )
    hostname: str | None = Field(default=None, max_length=255)
    platform: EndpointPlatformInfo = Field(default_factory=EndpointPlatformInfo)
    agent_version: str | None = Field(default=None, max_length=32)
    claimed_ips: list[str] = Field(default_factory=list, description="IPهای اعلامی (اطلاعات اعلام‌شده، نه تأییدشده).")
    mac: str | None = Field(default=None, max_length=64)
    gateway: str | None = Field(default=None, max_length=64)


class ClaimRequest(BaseModel):
    """پیگیری وضعیت درخواست ثبت‌نام با اثبات مالکیت (کلید هویت)."""

    identity_key: str = Field(
        min_length=16, max_length=256,
        description="کلید هویت تصادفی عامل — صرفاً برای تطبیق هش؛ فقط یک‌بار در پاسخ APPROVED اعتبارنامه صادر می‌شود.",
    )

    credential_hash: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$",
        description="هش اعتبارنامهٔ آماده‌شده توسط عامل برای بازیابی امن پس از قطع ارتباط.",
    )


# ---------------------------------------------------------------------------
# Endpoint traffic monitoring (v6)
# ---------------------------------------------------------------------------


class TrafficInterfaceSample(BaseModel):
    """شمارنده‌های یک رابط روی نقطه‌پایان (metadata؛ بدون payload)."""

    model_config = {"extra": "ignore"}

    interface: str = Field(max_length=64, description="نام رابط.")
    rx_bytes: int = Field(ge=0, description="مجموع بایت دریافتی از بوت/شمارنده.")
    tx_bytes: int = Field(ge=0, description="مجموع بایت ارسالی از بوت/شمارنده.")


class TrafficConnection(BaseModel):
    """یک اتصال فعال گزارش‌شده (بدون محتوای پیام‌ها)."""

    model_config = {"extra": "ignore"}

    local: str = Field(max_length=64, description="آدرس:پورت محلی.")
    remote: str = Field(max_length=64, description="آدرس:پورت مقصد.")
    state: str | None = Field(default=None, max_length=32)
    interface: str | None = Field(default=None, max_length=64)


class TrafficSampleRequest(BaseModel):
    """گزارش دوره‌ای ترافیک همان سیستم (فقط خود میزبان — نه کل LAN)."""

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "collected_at_epoch": 1793594400.0,
                    "interfaces": [{"interface": "eth0", "rx_bytes": 1823456789, "tx_bytes": 234567890}],
                    "connections": [{"local": "192.168.1.51:52311", "remote": "142.250.185.68:443",
                                     "state": "ESTAB", "interface": "eth0"}],
                }
            ]
        }
    }

    delivery_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,128}$")
    collected_at_epoch: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    interfaces: list[TrafficInterfaceSample] = Field(
        default_factory=list, description="حداکثر ۲۰ رابط؛ نمونه‌های بیشتر رد می‌شوند."
    )
    connections: list[TrafficConnection] = Field(
        default_factory=list, description="اتصال‌های فعال (حداکثر ۵۰ مورد)."
    )


class EnrollmentRejectBody(BaseModel):
    reason: str | None = Field(default=None, max_length=500, description="دلیل رد (برای سابقه).")


# ---------------------------------------------------------------------------
# Persistent knowledge base (v9) — AI memory
# ---------------------------------------------------------------------------


class AdminMemoryCreate(BaseModel):
    """Administrator-created memory — enters APPROVED directly, these remain
    usable knowledge from the very first analysis."""
    model_config = {"extra": "ignore"}

    title: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    category: str = Field(
        description=("approved_service | known_process | known_false_positive | "
                     "known_network_behavior | known_device | incident_resolution | "
                     "diagnostic_playbook")
    )
    agent_id: str | None = None
    host: str | None = None
    process: str | None = None
    service: str | None = None
    network: str | None = Field(default=None, description="CIDR، مثلاً 192.168.1.0/24")
    scope: str = Field(default="agent")
    confidence: str | None = None
    expires_at: str | None = Field(default=None, description="تاریخ/زمان انقضا به شکل ISO؛ خالی = دائمی تا لغو")
    evidence: list[str] = Field(default_factory=list, max_length=20)


class AdminMemoryRevokeBody(BaseModel):
    model_config = {"extra": "ignore"}

    reason: str | None = Field(default=None, max_length=500)


class AdminMemoryUpdateBody(BaseModel):
    model_config = {"extra": "ignore"}

    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    confidence: str | None = None
    expires_at: str | None = None  # null = "no expiry"


class AdminQuestionCreate(BaseModel):
    """Administrator question for the local model. No tools are run; the
    round-trip is answer + a gated memory proposal only."""
    model_config = {"extra": "ignore"}

    question: str = Field(min_length=3, max_length=1000)
    agent_id: str | None = None
    alert_id: int | None = Field(
        default=None, description="اختیاری: سؤال با شواهد همین هشدار همراه می‌شود."
    )


# ---------------------------------------------------------------------------
# AI security-alert analysis (v5)
# ---------------------------------------------------------------------------


class AlertAnalysis(BaseModel):
    """خروجی ساختاریافته‌ی تحلیل هشدار توسط مدل — پیش از ذخیره اعتبارسنجی می‌شود."""

    model_config = {"extra": "ignore", "str_strip_whitespace": True}

    summary: str = Field(min_length=1, description="خلاصه و تفسیر رویداد (فارسی).")
    importance: Literal["low", "medium", "high"] = Field(description="اهمیت امنیتی.")
    evidence: list[str] = Field(default_factory=list, description="شواهد مشخص موجود در خود رکورد.")
    anomaly_likelihood: Literal["low", "medium", "high", "unknown"] = Field(
        description="احتمال غیرعادی بودن رفتار (تشخیص، نه قطعیت)."
    )
    confidence: Literal["low", "medium", "high", "unknown"] = Field(
        description="میزان اطمینان تحلیل."
    )
    recommendation: str = Field(min_length=1, description="پیشنهاد اقدام بعدی برای مدیر شبکه (فارسی).")
    memories_used: list[str] = Field(
        default_factory=list,
        description=(
            "شناسه‌ی حافظه‌های تأییدشده‌ای که واقعاً در این تحلیل استفاده شدند؛ "
            "شناسه‌های خارج از فهرست داده‌شده در پرامپت نادیده گرفته می‌شوند."
        ),
    )


# ---------------------------------------------------------------------------
# Monitoring Foundation & Telemetry Schemas (v12)
# ---------------------------------------------------------------------------


class MetricItemDefinition(BaseModel):
    """تعریف مشخصات یک قلم پایش و متریک در کاتالوگ."""

    model_config = {"extra": "ignore"}

    key: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z][A-Za-z0-9_.-]*$", description="کلید یکتا و پایدار متریک")
    name: str = Field(min_length=1, max_length=100, description="نام خوانای متریک")
    description: str | None = Field(default=None, max_length=4096, description="توضیح کاربرد متریک")
    data_type: Literal["numeric", "counter", "rate", "gauge", "state", "text"] = Field(default="numeric", description="نوع داده متریک")
    unit: str | None = Field(default=None, max_length=64, description="واحد سنجش: percent | bytes | packets | seconds | ms | count")
    collection_source: str = Field(default="agent_push", min_length=1, max_length=64, description="منبع جمع‌آوری: agent_push | agent_task | server_icmp | server_tcp | snmp | synthetic")
    interval_seconds: int = Field(default=60, ge=1, le=86400, description="دوره زمانی پیشنهادی بر حسب ثانیه")
    enabled: bool = Field(default=True, description="وضعیت فعال/غیرفعال")
    resource_type: str = Field(default="host", min_length=1, max_length=64, description="نوع منبع: host | interface | disk | filesystem | service | cpu")
    metadata: dict[str, Any] = Field(default_factory=dict, description="تنظیمات یا فراداده تکمیلی")


class MetricSampleSubmission(BaseModel):
    """نمونه مقدار ثبت‌شده برای یک متریک مشخص و منبع وابسته."""

    model_config = {"extra": "ignore"}

    metric_key: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z][A-Za-z0-9_.-]*$", description="کلید متریک ثبت‌شده")
    resource_type: str = Field(default="host", min_length=1, max_length=64, description="نوع منبع: host | interface | disk | service")
    resource_name: str = Field(default="", max_length=256, description="شناسه منبع مشخص، مانند eth0 یا /dev/sda1")
    value: float | int | str | bool | None = Field(default=None, description="مقدار متریک (عددی یا متنی)")
    value_numeric: float | None = Field(default=None, strict=True, allow_inf_nan=False, description="مقدار عددی اختصاصی")
    value_text: str | None = Field(default=None, max_length=4096, description="مقدار متنی یا وضعیت اختصاصی")
    timestamp: str | None = Field(default=None, max_length=64, description="زمان نمونه‌برداری ISO؛ زمان بدون منطقه زمانی UTC محسوب می‌شود")
    ts_epoch: float | None = Field(default=None, strict=True, allow_inf_nan=False, description="زمان نمونه‌برداری به ثانیه epoch")
    source: str = Field(default="agent", min_length=1, max_length=64, description="منبع گزارش‌دهنده؛ در API عامل همواره agent است")
    agent_id: str | None = Field(default=None, min_length=1, max_length=128, description="شناسه عامل ثبت‌شده؛ API عامل هویت را از اعتبارنامه تعیین می‌کند")
    host_ip: str | None = Field(default=None, max_length=64, description="آدرس عددی میزبان برای جمع‌آورنده سمت سرور؛ در API عامل نادیده گرفته می‌شود")
    metadata: dict[str, Any] = Field(default_factory=dict, description="فراداده اختیاری نمونه")


class MetricBatchSubmission(BaseModel):
    """مجموعه نمونه‌های متریک ارسالی از طرف عامل یا جمع‌آورنده‌ها."""

    model_config = {"extra": "ignore"}

    samples: list[MetricSampleSubmission] = Field(
        min_length=1, max_length=500, description="فهرست نمونه‌های متریک"
    )
    delivery_id: str | None = Field(
        default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$",
        description="شناسه ثابت تحویل عامل؛ تکرار همان شناسه و محتوا بدون ثبت دوباره تأیید می‌شود",
    )


class MetricScheduleCreate(BaseModel):
    """ایجاد کار پایش زمان‌بندی‌شده."""

    model_config = {"extra": "ignore"}

    name: str = Field(min_length=1, max_length=100, description="نام کار زمان‌بندی‌شده")
    target_type: str = Field(default="server_icmp", min_length=1, max_length=64, description="نوع جمع‌آورنده ثبت‌شده؛ داخلی: server_icmp | synthetic")
    target_id: str = Field(min_length=1, max_length=100, description="شناسه هدف: آدرس IP یا شناسه عامل")
    metric_keys: list[str] = Field(min_length=1, max_length=50, description="فهرست کلیدهای متریک برای پایش")
    interval_seconds: int = Field(default=60, ge=5, le=86400, description="دوره زمانی پایش به ثانیه")
    enabled: bool = Field(default=True, description="فعال یا غیرفعال")


class RetentionPolicyRequest(BaseModel):
    """درخواست پیش‌نمایش یا اعمال سیاست نگه‌داری و پاک‌سازی داده‌ها."""

    model_config = {"extra": "forbid"}

    keep_non_alert_events_days: int | None = Field(
        default=None,
        ge=1, le=3650,
        description="تعداد روز نگه‌داری رویدادهای غیرهشدار؛ پیش‌فرض خالی یعنی غیرفعال بودن حذف شواهد خام",
    )
    keep_metric_samples_days: int | None = Field(default=30, ge=1, le=3650, description="روزهای نگه‌داری نمونه‌های متریک؛ null یعنی حذف غیرفعال")
    keep_finished_background_jobs_days: int | None = Field(default=14, ge=1, le=3650, description="روزهای نگه‌داری کارهای عملیاتی خاتمه‌یافته؛ شواهد تحقیقی محفوظ‌اند")
    keep_screenshot_artifacts_days: int | None = Field(default=None, ge=1, le=3650)
    keep_ai_activity_records: int | None = Field(default=1000, ge=1, le=10000, description="سقف فعالیت‌های عملیاتی پایان‌یافته؛ تحلیل امنیتی و فعالیت زنده محفوظ‌اند")
    batch_size: int = Field(default=500, ge=1, le=2000, description="حداکثر ردیف حذف در هر دسته")
    max_batches: int = Field(default=1, ge=1, le=10, description="حداکثر دسته برای هر گروه داده در یک درخواست")
    dry_run: StrictBool = Field(default=True, description="پیش‌نمایش بدون حذف واقعی")
    confirmed: StrictBool = Field(default=False, description="تأییدیه صریح مدیر برای حذف داده‌های مجاز")
