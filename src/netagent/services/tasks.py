"""Central task queue for endpoint agents.

Two authorization domains share one queue implementation but never one
authorization path:

- Diagnostic tasks (inventory_collection, connectivity_diagnostic, …) may be
  created by administrators through the admin API. They carry no secrets.
- Administrator execution tasks (admin_python_script, console_*) are created
  ONLY through the admin control plane after successful admin-token
  authentication, and are handed to agents inside a signed envelope
  (HMAC-SHA256 over the canonical payload, keyed per-agent).

The AI tool registry has no function that creates tasks; the LLM cannot
reach this module's admin entry points because they exist only on the
administrator router (which the model has no credentials for).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Any

from netagent.config import Settings
from netagent.database import Database
from netagent.schemas import ADMIN_TASK_TYPES, DIAGNOSTIC_TASK_TYPES
from netagent.security import canonical_json, sign_task
from netagent.scope import ToolScope, TargetNotAuthorized

# Task types the agent may run without signed-envelope verification
# (they are data-collection operations, not code execution).
UNSIGNED_TASK_TYPES = DIAGNOSTIC_TASK_TYPES

ENVELOPE_KIND = "netagent.admin-task.v1"
log = logging.getLogger("uvicorn.error.netagent.tasks")

# Map agent-advertised capabilities to the task types the agent may claim.
# "admin_exec" / "console" map to the signed admin task families.
CAPABILITY_TO_TASK_TYPES: dict[str, tuple[str, ...]] = {
    "inventory": ("inventory_collection",),
    "connectivity_diagnostic": ("connectivity_diagnostic",),
    "service_inventory": ("service_inventory",),
    "network_configuration": ("network_configuration",),
    "approved_network_diagnostic": ("approved_network_diagnostic",),
    "admin_exec": ("admin_python_script",),
    "console": ("console_session", "console_command", "console_terminate"),
    "screenshot": ("screen_capture",),
}
DEFAULT_CAPABILITIES = ("inventory", "connectivity_diagnostic", "service_inventory",
                        "network_configuration", "approved_network_diagnostic")


class TaskError(ValueError):
    """Invalid task request (unknown type, bad target, limits exceeded)."""


def new_task_id() -> str:
    return f"task_{secrets.token_hex(8)}"


def signing_key_for(settings: Settings, agent_id: str) -> str | None:
    """Per-agent envelope signing key derived from the master key.

    The master key lives in configuration only (never in the database, never
    in the LLM process inputs). Returns None when signing is unavailable.
    """
    master = (settings.task_signing_key or "").strip()
    if not master:
        return None
    from netagent.security import hash_secret

    return f"{hash_secret(master)}:{hash_secret(f'{master}:{agent_id}')}"


def build_signed_envelope(
    settings: Settings,
    *,
    agent_id: str,
    task_id: str,
    task_type: str,
    params: dict[str, Any],
    expires_epoch: float,
    protocol_version: int = 1,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Build the envelope handed to the agent for admin execution tasks.

    The signature covers the task identity, the destination agent, the
    parameters, and the expiry — so a captured envelope cannot be replayed
    against another agent, with other parameters, or after expiry.
    """
    key = signing_key_for(settings, agent_id)
    if key is None:
        raise TaskError(
            "TASK_SIGNING_KEY is not configured; admin execution tasks cannot be signed"
        )
    payload = {
        "kind": ENVELOPE_KIND,
        "task_id": task_id,
        "agent_id": agent_id,
        "type": task_type,
        "params_sha256": _params_digest(params),
        "expires_epoch": expires_epoch,
        "nonce": secrets.token_hex(8),
    }
    if protocol_version == 2:
        from netagent.services.signing import agent_credential
        key, version_id = agent_credential(settings, agent_id)
        payload.update(kind="netagent.admin-task.v2", protocol_version=2,
                       key_id=version_id, timeout_seconds=timeout_seconds)
    elif protocol_version != 1:
        raise TaskError("unsupported signing protocol")
    payload["signature"] = sign_task(payload, key)
    return payload


def _params_digest(params: dict[str, Any]) -> str:
    import json

    blob = json.dumps(params or {}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def create_diagnostic_task(
    db: Database,
    settings: Settings,
    *,
    agent_id: str,
    task_type: str,
    params: dict[str, Any] | None,
    created_by: str,
    priority: int = 5,
    timeout_seconds: int | None = None,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    if task_type not in DIAGNOSTIC_TASK_TYPES:
        raise TaskError(f"unknown diagnostic task type: {task_type!r}")
    agent = db.get_agent(agent_id)
    if agent is None or agent.get("status") == "revoked":
        raise TaskError("agent not found or revoked")
    if db.pending_task_count(agent_id) >= 100:
        raise TaskError("too many pending tasks for this agent")
    params = _bound_params(params)
    if task_type == "connectivity_diagnostic":
        params = authorize_connectivity_params(settings, params)
    return db.create_task(
        task_id=new_task_id(),
        agent_id=agent_id,
        type=task_type,
        params=params,
        origin="admin",
        created_by=created_by,
        timeout_seconds=timeout_seconds or settings.agent_task_default_timeout_seconds,
        ttl_seconds=ttl_seconds or settings.agent_task_default_ttl_seconds,
        priority=priority,
    )


def authorize_connectivity_params(settings: Settings, params: dict) -> dict:
    """Pin every remote diagnostic to an authorized numerical address.

    Run both at admission and dispatch, so old queued tasks and changed
    policy cannot bypass the same ToolScope used by local/LLM tools.
    """
    host = ToolScope(settings, []).authorize(
        params.get("host") or params.get("target"), hostname=True, host_only=True,
    )
    return {**params, "host": host, "target": host}


def create_admin_script_task(
    db: Database,
    settings: Settings,
    *,
    agent: dict[str, Any],
    code: str,
    created_by: str,
    timeout_seconds: int | None = None,
    note: str | None = None,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    """Create an administrator Python-execution task with a signed envelope.

    Requires: the feature flag on the server, signing key configured, and the
    target agent advertising the `admin_exec` capability. The plain script is
    stored (bounded) for the audit trail; the signature covers its digest.
    """
    if not settings.allow_admin_python_exec:
        raise TaskError("remote python execution is disabled on this server (ALLOW_ADMIN_PYTHON_EXEC)")
    if task_type_disabled(settings, agent, "admin_exec"):
        raise TaskError("target agent does not advertise the admin_exec capability")
    code_bytes = len(code.encode("utf-8"))
    if code_bytes == 0 or code_bytes > settings.admin_script_max_bytes:
        raise TaskError(f"script size must be 1..{settings.admin_script_max_bytes} bytes")
    timeout = min(
        timeout_seconds or settings.admin_script_max_runtime_seconds,
        settings.admin_script_max_runtime_seconds,
    )
    task_id = new_task_id()
    ttl = ttl_seconds or settings.agent_task_default_ttl_seconds
    params: dict[str, Any] = {
        "code": code,
        "timeout_seconds": timeout,
        "note": (note or None),
    }
    task = db.create_task(
        task_id=task_id,
        agent_id=agent["id"],
        type="admin_python_script",
        params=params,
        origin="admin",
        created_by=created_by,
        timeout_seconds=timeout,
        ttl_seconds=ttl,
        priority=3,
    )
    task["envelope"] = build_signed_envelope(
        settings,
        agent_id=agent["id"],
        task_id=task_id,
        task_type="admin_python_script",
        params=params,
        expires_epoch=task["expiry_epoch"] or (time.time() + ttl),
        protocol_version=2 if "task_signing_v2" in (agent.get("capabilities") or []) else 1,
        timeout_seconds=timeout,
    )
    return task


def task_type_disabled(settings: Settings, agent: dict[str, Any], capability: str) -> bool:
    caps = agent.get("capabilities") or []
    return capability not in caps


def dispatch_task(
    db: Database,
    settings: Settings,
    agent: dict[str, Any],
    *,
    supported_types: list[str] | None = None,
    control_only: bool = False,
    signing_key_id: str | None = None,
    poll_id: str | None = None,
    prefer_diagnostic: bool = False,
    accept_screenshot: bool = True,
) -> dict[str, Any] | None:
    """Claim the next runnable task for one agent and shape the wire message.

    ``supported_types`` holds agent *capabilities* (inventory, admin_exec,
    console, …) which are mapped to task types. Unsigned diagnostic tasks go
    out as-is. Admin execution tasks go out only inside their signed
    envelope, and only when the server-side policy enables them.
    """
    caps = set(supported_types or agent.get("capabilities") or DEFAULT_CAPABILITIES)
    from netagent.services.signing import key_id, legacy_allowed
    protocol_v2 = "task_signing_v2" in caps
    allowed: set[str] = set()
    for cap in caps:
        types = CAPABILITY_TO_TASK_TYPES.get(cap, ())
        if not types:
            continue
        if types[0] in ADMIN_TASK_TYPES:
            if not protocol_v2 and not legacy_allowed(db, settings):
                continue
            # Central policy gate: admin task families are claimable only when
            # both the server feature flag and the signing key are present.
            if types[0] == "admin_python_script" and not settings.allow_admin_python_exec:
                continue
            if types[0].startswith("console") and not settings.allow_admin_python_console:
                continue
            if types[0] == "screen_capture" and not (settings.allow_admin_screenshot and accept_screenshot):
                continue
            if not (settings.task_signing_key or "").strip():
                continue
            if signing_key_id is not None and (
                not protocol_v2 or signing_key_id == "none" or signing_key_id != key_id(settings)
            ):
                continue
        allowed.update(types)
    if control_only:
        allowed &= {"console_terminate"}
    started = time.perf_counter()
    task = None
    if prefer_diagnostic and not control_only:
        task = db.claim_next_task(agent["id"], allowed_types=sorted(allowed & UNSIGNED_TASK_TYPES), poll_id=poll_id)
    if task is None:
        task = db.claim_next_task(agent["id"], allowed_types=sorted(allowed), poll_id=poll_id)
    log.debug("dispatch claimed=%s control_only=%s query_ms=%.2f",
              task is not None, control_only, (time.perf_counter() - started) * 1000)
    if task is None:
        return None
    if task["type"] == "connectivity_diagnostic":
        try:
            task["params"] = authorize_connectivity_params(settings, task.get("params") or {})
        except TargetNotAuthorized as exc:
            with db.transaction():
                db.complete_task(task["id"], ok=False, result={}, error=f"scope denied: {exc}")
                db.record_audit(actor="system", action="task.scope_denied", target=task["id"],
                                detail={"agent_id": agent["id"], "reason": str(exc)})
            return None

    message: dict[str, Any] = {
        "task_id": task["id"],
        "type": task["type"],
        "created_at": task["created_at"],
        "expires_at": task["expires_at"],
        "timeout_seconds": task["timeout_seconds"],
    }
    if task["type"] in UNSIGNED_TASK_TYPES:
        message["params"] = task.get("params") or {}
        return message

    # Admin execution task: attach the signed envelope with the parameters.
    params = task.get("params") or {}
    message["params"] = params
    message["envelope"] = build_signed_envelope(
        settings,
        agent_id=agent["id"],
        task_id=task["id"],
        task_type=task["type"],
        params=params,
        expires_epoch=task["expiry_epoch"] or time.time() + 60,
        protocol_version=2 if protocol_v2 else 1,
        timeout_seconds=task["timeout_seconds"],
    )
    return message


@dataclass
class PreparedResult:
    ok: bool
    result: dict[str, Any]
    error: str | None
    digest: str
    png: bytes | None
    duration_ms: float | None


def _validate_png_chunks(png: bytes) -> None:
    # Validate chunk boundaries and CRCs without decompressing pixels. Bound
    # chunk count as well as bytes, including on a malformed capture.
    cursor = 8
    image_data = False
    view = memoryview(png)
    for _ in range(2048):
        if cursor + 12 > len(png):
            break
        size = int.from_bytes(png[cursor:cursor + 4], "big")
        kind = png[cursor + 4:cursor + 8]
        end = cursor + 8 + size
        if end + 4 > len(png) or binascii.crc32(view[cursor + 4:end]) != int.from_bytes(png[end:end + 4], "big"):
            break
        if kind == b"IDAT" and size:
            image_data = True
        if kind == b"IEND":
            if image_data and size == 0 and end + 4 == len(png):
                return
            break
        cursor = end + 4
    raise ValueError("PNG contains incomplete or invalid image chunks")


def decode_screenshot(result: dict, limit: int) -> tuple[bytes, dict]:
    encoded = result.get("data_base64")
    if not isinstance(encoded, str) or len(encoded) > 4 * ((limit + 2) // 3):
        raise ValueError("screenshot PNG is missing or exceeds the server byte limit")
    try:
        png = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("screenshot is not valid Base64") from None
    if len(png) > limit:
        raise ValueError("screenshot PNG exceeds the server byte limit")
    if (len(png) < 45 or png[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
            or png[-12:] != b"\x00\x00\x00\x00IEND\xaeB\x60\x82"):
        raise ValueError("screenshot is an empty or invalid PNG")
    width, height = int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")
    if width < 1 or height < 1 or width * height > 64_000_000:
        raise ValueError("screenshot dimensions are invalid or exceed the pixel limit")
    _validate_png_chunks(png)
    metadata = {"format": "png", "size_bytes": len(png), "width": width, "height": height,
                "sha256": hashlib.sha256(png).hexdigest(), "content_type": "image/png"}
    if isinstance(result.get("tool"), str):
        metadata["tool"] = result["tool"][:40]
    return png, metadata


def prepare_agent_result(
    db: Database, settings: Settings, *, agent: dict[str, Any], task_id: str, ok: bool,
    result: dict[str, Any] | None, error: str | None, result_id: str | None,
    duration_ms: float | None,
) -> PreparedResult:
    """Validate and decode outside the SQLite write transaction."""
    task = db.get_task(task_id, compact=True, include_receipt=False)
    if task is None:
        raise TaskError("task not found")
    if task["agent_id"] != agent["id"]:
        raise TaskError("task belongs to another agent")
    digest = hashlib.sha256(canonical_json({"ok": ok, "result": result, "error": error})).hexdigest() if result_id else ""
    if result_id and db.get_task_result_receipt(task_id, include_late=False):
        return PreparedResult(ok, {}, error, digest, None, duration_ms)
    png = None
    if task["type"] == "screen_capture":
        if ok:
            started = time.perf_counter()
            try:
                png, result = decode_screenshot(result or {}, settings.screenshot_max_bytes)
                result["artifact_id"] = task_id
            except ValueError as exc:
                ok, result, error = False, {}, str(exc)
            log.debug("screenshot decode_ms=%.2f bytes=%s", (time.perf_counter() - started) * 1000,
                      len(png) if png else 0)
        else:
            result = {}
    else:
        result = _bound_result(result, settings.agent_max_task_result_bytes)
    return PreparedResult(ok, result, error, digest, png, duration_ms)


def complete_task_from_agent(
    db: Database, settings: Settings, *, agent: dict[str, Any], task_id: str,
    prepared: PreparedResult, result_id: str | None = None,
) -> dict[str, Any]:
    """Commit a prepared result, artifact and stable receipt together."""
    task = db.get_task(task_id, compact=True, include_receipt=False)
    if task is None:
        raise TaskError("task not found")
    if task["agent_id"] != agent["id"]:
        raise TaskError("task belongs to another agent")
    if result_id:
        receipt = db.get_result_receipt(result_id) or db.get_task_result_receipt(task_id, include_late=False)
        if receipt:
            if (receipt["agent_id"], receipt["task_id"], receipt["result_id"], receipt["payload_sha256"]) != (
                agent["id"], task_id, result_id, prepared.digest
            ):
                raise TaskError("result idempotency conflict")
            return {**task, "accepted": True, "duplicate": True,
                    "ack": _result_ack(result_id, task_id, agent["id"])}
    if task["status"] in {"pending", "dispatched"} and task["expiry_epoch"] is not None and task["expiry_epoch"] <= time.time():
        db.expire_task_if_due(task_id, time.time())
        task = db.get_task(task_id, compact=True, include_receipt=False)
    if task["status"] == "dispatched":
        artifact = None
        if prepared.png is not None:
            started = time.perf_counter()
            if not db.store_screenshot(task_id, prepared.png, byte_budget=settings.screenshot_artifact_budget_bytes):
                raise TaskError("screenshot artifact storage is at capacity")
            artifact = prepared.result
            log.debug("screenshot store_ms=%.2f stored=%s", (time.perf_counter() - started) * 1000,
                      artifact is not None)
        task = db.complete_task(task_id, ok=prepared.ok, result=prepared.result, error=prepared.error,
                                max_result_bytes=settings.agent_max_task_result_bytes,
                                duration_ms=prepared.duration_ms, result_metadata=artifact, compact=bool(result_id))
        disposition = "completed"
    elif result_id and task["status"] in {"expired", "cancelled"}:
        if prepared.png is not None and not db.store_screenshot(
            task_id, prepared.png, byte_budget=settings.screenshot_artifact_budget_bytes,
        ):
            # Keep the immutable result in the Agent outbox until capacity is available.
            raise TaskError("screenshot artifact storage is at capacity")
        task["accepted"] = True
        disposition = "late"
    else:
        task["accepted"] = False
        task["rejection_reason"] = f"task status is '{task['status']}'"
        return task
    if result_id:
        db.record_result_receipt(
            result_id=result_id, task_id=task_id, agent_id=agent["id"], digest=prepared.digest,
            disposition=disposition,
            late_result={"ok": prepared.ok, "result": prepared.result, "error": prepared.error} if disposition == "late" else None,
        )
        task["ack"] = _result_ack(result_id, task_id, agent["id"])
        task["delivery_disposition"] = disposition
    return task


def _result_ack(result_id: str, task_id: str, agent_id: str) -> dict[str, str]:
    return {"status": "stored", "result_id": result_id, "task_id": task_id, "agent_id": agent_id}


def _bound_params(params: dict[str, Any] | None) -> dict[str, Any]:
    import json

    blob = json.dumps(params or {}, ensure_ascii=False, default=str)
    if len(blob.encode("utf-8")) > 64 * 1024:
        raise TaskError("task params too large")
    return params or {}


def _bound_result(result: dict[str, Any] | None, max_bytes: int) -> dict[str, Any]:
    import json

    if result is None:
        return {}
    blob = json.dumps(result, ensure_ascii=False, default=str)
    if len(blob.encode("utf-8")) <= max_bytes:
        return result
    return {"truncated": True, "excerpt": blob[: max_bytes // 8]}
