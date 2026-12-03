"""Administrator-only interactive Python console (server side).

Architecture:
- Sessions/commands live in SQLite; execution happens on the endpoint agent,
  inside the SAME task channel used for diagnostics (no extra port).
- Every console_* task travels inside a signed envelope (HMAC-SHA256, per
  agent key) — the agent verifies origin, destination, expiry, and replay
  before touching its interpreter subprocess.
- The AI tool registry contains no console function; these entry points are
  reachable only through the administrator router with an admin token.
- Sessions are bound to one admin identity and one agent; cross-use is
  rejected. Idle/TTL expiry closes sessions; the agent kills the interpreter.
"""

from __future__ import annotations

import math
import secrets
import time
from typing import Any

from netagent.config import Settings
from netagent.database import Database
from netagent.services import tasks as task_service


class ConsoleError(ValueError):
    """Console request rejected (disabled, limits, wrong owner, expired…)."""


def _require_enabled(settings: Settings) -> None:
    if not settings.allow_admin_python_console:
        raise ConsoleError("interactive console is disabled on this server (ALLOW_ADMIN_PYTHON_CONSOLE)")
    if not (settings.task_signing_key or "").strip():
        raise ConsoleError("TASK_SIGNING_KEY is not configured; console tasks cannot be signed")


def create_session(
    db: Database, settings: Settings, *, agent: dict[str, Any], actor: str,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    _require_enabled(settings)
    if "console" not in (agent.get("capabilities") or []):
        raise ConsoleError("target agent does not advertise the console capability")
    if agent.get("status") == "revoked":
        raise ConsoleError("agent is revoked")
    with db.transaction():
        db.sweep_console_sessions(actor=actor)
        if db.count_active_console_sessions(actor=actor) >= settings.console_max_sessions_per_admin:
            raise ConsoleError("session limit for this administrator reached")
        if db.count_active_console_sessions(agent_id=agent["id"]) >= settings.console_max_sessions_per_agent:
            raise ConsoleError("session limit for this agent reached")

        session_id = f"con_{secrets.token_hex(6)}"
        ttl = ttl_seconds or settings.console_session_ttl_seconds
        session = db.create_console_session(
            session_id=session_id,
            agent_id=agent["id"],
            actor=actor,
            ttl_seconds=ttl,
            idle_timeout_seconds=settings.console_idle_timeout_seconds,
            policy={
                "command_timeout_seconds": settings.console_command_timeout_seconds,
                "max_output_bytes": settings.console_max_output_bytes,
                "max_code_bytes": settings.console_max_code_bytes,
            },
        )
        task = db.create_task(
            task_id=task_service.new_task_id(),
            agent_id=agent["id"],
            type="console_session",
            params={
                "session_id": session_id,
                "mode": "start",
                "idle_timeout_seconds": settings.console_idle_timeout_seconds,
                "session_expiry_epoch": session["expiry_epoch"],
            },
            origin="admin",
            created_by=actor,
            timeout_seconds=settings.console_command_timeout_seconds,
            ttl_seconds=120,
            priority=2,
        )
        session["start_task_id"] = task["id"]
        db.record_audit(
            actor=actor, action="console.session.create",
            target=agent["id"],
            detail={"session_id": session_id, "ttl_seconds": ttl},
        )
        return session


def get_owned_session(db: Database, session_id: str, actor: str) -> dict[str, Any]:
    session = db.get_console_session(session_id)
    if session is None:
        raise ConsoleError("session not found")
    if session["actor"] != actor:
        raise ConsoleError("session belongs to another administrator")
    return session


def _is_idle_expired(session: dict[str, Any]) -> bool:
    """True when the session has been inactive longer than its idle window."""
    idle = session.get("idle_timeout_seconds")
    last = session.get("last_active_at")
    if not idle or not last:
        return False
    try:
        from datetime import datetime
        last_dt = datetime.fromisoformat(str(last))
    except (TypeError, ValueError):
        return False
    if last_dt.tzinfo is None:
        from datetime import timezone
        last_dt = last_dt.replace(tzinfo=timezone.utc)
    return (time.time() - last_dt.timestamp()) > int(idle)


def _ensure_usable(session: dict[str, Any]) -> None:
    if session["status"] != "active":
        raise ConsoleError(f"session is {session['status']}")
    if session.get("expiry_epoch") and time.time() > session["expiry_epoch"]:
        raise ConsoleError("session expired")
    if _is_idle_expired(session):
        raise ConsoleError("session idle-expired")


def submit_command(
    db: Database, settings: Settings, *, session: dict[str, Any], code: str,
) -> dict[str, Any]:
    _require_enabled(settings)
    with db.transaction():
        session = get_owned_session(db, session["id"], session["actor"])
        _ensure_usable(session)
        code_bytes = len(code.encode("utf-8"))
        if not code_bytes or code_bytes > settings.console_max_code_bytes:
            raise ConsoleError(f"code size must be 1..{settings.console_max_code_bytes} bytes")
        if db.count_pending_console_commands(session["id"]) >= settings.console_max_pending_commands:
            raise ConsoleError("too many pending commands for this session")

        command_id = f"cmd_{secrets.token_hex(6)}"
        seq = db.next_console_seq(session["id"])
        command = db.create_console_command(
            command_id=command_id, session_id=session["id"], seq=seq, code=code,
        )
        task = db.create_task(
            task_id=task_service.new_task_id(),
            agent_id=session["agent_id"],
            type="console_command",
            params={
                "session_id": session["id"],
                "command_id": command_id,
                "code": code,
                "timeout_seconds": settings.console_command_timeout_seconds,
            },
            origin="admin",
            created_by=session["actor"],
            timeout_seconds=settings.console_command_timeout_seconds,
            ttl_seconds=max(120, settings.console_command_timeout_seconds * 2),
            priority=1,
        )
        db.update_console_session(session["id"], touch=True)
        db.record_audit(
            actor=session["actor"], action="console.command.submit",
            target=session["agent_id"],
            detail={"session_id": session["id"], "command_id": command_id, "seq": seq,
                    "code_bytes": code_bytes},
        )
        command["task_id"] = task["id"]
        return command


def cancel_command(db: Database, settings: Settings, *, session: dict[str, Any], command_id: str) -> dict[str, Any]:
    _require_enabled(settings)
    with db.transaction():
        command = db.get_console_command(command_id)
        if command is None or command["session_id"] != session["id"]:
            raise ConsoleError("command not found in this session")
        if command["status"] == "queued":
            db.cancel_console_tasks(session["id"], "command cancelled before dispatch", command_id=command_id)
        elif command["status"] in ("dispatched", "running"):
            _schedule_termination(db, session, mode="cancel", command_id=command_id)
            db.set_console_command_status(command_id, "cancelling")
            db.update_console_session(session["id"], status="terminating", expected=("active",))
            db.cancel_console_tasks(session["id"], "console command cancellation closes the interpreter",
                                    keep_command=command_id)
        return db.get_console_command(command_id) or {}


def _schedule_termination(db: Database, session: dict[str, Any], *, mode: str, command_id: str | None = None):
    db.create_task(
        task_id=task_service.new_task_id(), agent_id=session["agent_id"], type="console_terminate",
        params={"session_id": session["id"], "command_id": command_id, "mode": mode},
        origin="admin", created_by=session["actor"], timeout_seconds=30, ttl_seconds=60, priority=0,
    )


def terminate_session(
    db: Database, settings: Settings, *, session: dict[str, Any], reason: str = "administrator"
) -> dict[str, Any]:
    with db.transaction():
        session = get_owned_session(db, session["id"], session["actor"])
        if session["status"] in ("terminated", "expired", "lost", "failed"):
            return session
        if session["status"] != "terminating":
            _schedule_termination(db, session, mode="terminate")
        db.update_console_session(session["id"], status="terminated")
        db.cancel_console_tasks(session["id"], "session terminated")
        db.record_audit(
            actor=session["actor"], action="console.session.terminate",
            target=session["agent_id"], detail={"session_id": session["id"], "reason": reason},
        )
        return db.get_console_session(session["id"]) or session


def apply_agent_result(
    db: Database, settings: Settings, *, task: dict[str, Any], result: dict[str, Any] | None
) -> None:
    """Update console state with the accepted task result in the same transaction."""
    result = result or {}
    params = task.get("params") or {}
    ttype = task["type"]
    session_id = params.get("session_id")
    command_id = params.get("command_id")
    if not session_id:
        return
    succeeded = task["status"] == "succeeded" and result.get("ok") is True
    error = str(result.get("error") or task.get("error") or "")[:1000] or None
    if ttype == "console_session":
        status = "active" if succeeded else "failed"
        db.update_console_session(session_id, status=status, touch=True, expected=("creating",), error=error)
    elif ttype == "console_command" and command_id:
        limit = settings.console_max_output_bytes
        out, err = (str(result.get(key) or "").encode("utf-8", errors="replace") for key in ("stdout", "stderr"))
        duration = result.get("duration_ms")
        if not isinstance(duration, (int, float)) or not math.isfinite(duration) or duration < 0:
            duration = task.get("duration_ms") or 0
        db.complete_console_command(
            command_id, ok=succeeded,
            stdout=out[:limit].decode("utf-8", "ignore"), stderr=err[:limit].decode("utf-8", "ignore"),
            result_repr=str(result.get("result_repr") or "")[:2000] or None,
            error=error or (err[:1000].decode("utf-8", "ignore") if not succeeded and err else None),
            duration_ms=duration, truncated=bool(result.get("truncated")) or max(len(out), len(err)) > limit,
        )
        if result.get("session_lost"):
            db.update_console_session(session_id, status="lost", expected=("active",), error=error)
            db.cancel_console_tasks(session_id, "interpreter was lost")
        else:
            db.update_console_session(session_id, touch=True)
    elif ttype == "console_terminate":
        status = "terminated" if task["status"] == "succeeded" else "lost"
        db.update_console_session(session_id, status=status, expected=("creating", "active", "terminating"), error=error)
        db.cancel_console_tasks(session_id, "session terminated")


def sweep(db: Database) -> int:
    """Settle expired sessions during endpoint housekeeping."""
    return db.sweep_console_sessions()
