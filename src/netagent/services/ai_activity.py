"""Observable trace of every real LLM activity (AI Activity Monitor).

Goal: the operator must be able to see *exactly* what the local model is
doing — when a request was created, when it reached Msty, whether the model
produced a first token, which tools ran, and how long everything took.

Design rules:
- **No synthetic stages.** The timeline contains only milestones that really
  happened; a stage that never occurred is never displayed or pre-filled.
- No raw chain-of-thought is stored or shown. The trace stores the *request
  context summary*, tool calls, an outcome summary and timings — genuine
  observability, not private-reasoning exposure.
- Storage is bounded (oldest rows pruned) so the database cannot grow forever.
- Tracing is best-effort: a failure inside the tracer must never break the
  analysis task it observes.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any

from netagent.agent.llm_client import LLMClient, LLMStreamEmpty, LLMTruncated, analysis_deadline, request_context
from netagent.database import Database

log = logging.getLogger("netagent.ai_activity")

# Bounded context digest stored per request (chars) — enough to see *what*
# was analyzed, never the full untrusted evidence blob.
_MAX_CONTEXT_CHARS = 600


class ActivityTrace:
    """Lifecycle handle for one LLM-backed task. State lives in the Database
    (so it survives restarts); the handle itself only holds IDs."""

    def __init__(self, db: Database, *, task_type: str, model: str | None,
                 refs: list[dict[str, Any]] | None = None,
                 prompt_version: str | None = None,
                 context_summary: str | None = None):
        self.db = db
        self.task_type = task_type
        self.refs = refs or []
        self._model_call_id: str | None = None
        try:
            self.request_id = db.create_ai_activity(
                request_id=f"act_{uuid.uuid4().hex[:24]}",
                task_type=task_type, refs=refs, model=model,
                prompt_version=prompt_version,
                context_summary=context_summary[:_MAX_CONTEXT_CHARS]
                if context_summary else None,
            )
        except Exception:  # tracing must never break the task itself
            log.exception("failed to create an activity trace")
            self.request_id = ""

    def mark(self, stage: str, **kwargs: Any) -> None:
        """Append a *real* milestone to the timeline (fails silently)."""
        if not self.request_id:
            return
        try:
            self.db.stage_ai_activity(self.request_id, stage, **kwargs)
        except Exception:  # pragma: no cover - observability must not hurt
            log.exception("failed to record activity stage")

    def sent(self, *, provider: str | None = None, model: str | None = None, streaming: bool | None = None) -> None:
        """Recorded immediately before the request is handed over."""
        self.mark("SENT_TO_LLM", provider=provider, model=model, streaming=streaming)

    def model_call_started(self) -> None:
        """The client passed its lock/cooldown and is invoking the provider."""
        self._model_call_id = uuid.uuid4().hex
        self.mark("MODEL_CALL_STARTED", call_id=self._model_call_id)

    def deferred(self) -> None:
        self.mark("ANALYSIS_DEFERRED")

    def stream_finished(
        self, *, finish_reason: str | None = None,
        prompt_tokens: int | None = None, completion_tokens: int | None = None,
    ) -> None:
        """Real stream termination info (finish_reason / token usage) as
        provided by the provider; never synthesized."""
        self.mark(
            "STREAM_FINISHED",
            finish_reason=finish_reason,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            call_id=self._model_call_id,
        )

    def first_token(self, first_token_ms: float, streaming: bool) -> None:
        self.mark(
            "FIRST_TOKEN_RECEIVED",
            first_token_ms=round(first_token_ms, 1), streaming=streaming,
        )

    def complete(self, *, outcome_summary: str | None = None) -> None:
        if not self.request_id:
            return
        try:
            self.db.finish_ai_activity(
                self.request_id, outcome_summary=outcome_summary,
                status="COMPLETED",
            )
        except Exception:  # pragma: no cover
            log.exception("failed to close an activity trace")

    def fail(self, error: str, *, timeout: bool = False) -> None:
        if not self.request_id:
            return
        try:
            self.db.finish_ai_activity(
                self.request_id, error=error,
                status="TIMEOUT" if timeout else "FAILED",
            )
        except Exception:  # pragma: no cover
            log.exception("failed to close an activity trace")

    @staticmethod
    def context_digest(payload: Any, max_chars: int = _MAX_CONTEXT_CHARS) -> str:
        try:
            blob = json.dumps(payload, ensure_ascii=False, default=str, sort_keys=True)
        except (TypeError, ValueError):
            blob = str(payload)
        return blob[:max_chars]


def traced_chat(llm, messages, *, trace=None, max_tokens=None, response_format=None, streaming=True,
                before_dispatch=None):
    if not isinstance(llm, LLMClient):
        return _traced_chat(llm, messages, trace=trace, before_dispatch=before_dispatch)
    fields = {}
    if trace:
        fields.update(activity_id=trace.request_id, analysis_type=trace.task_type)
        refs = trace.refs
        if refs:
            ref = refs[0]
            fields.update({k: ref[k] for k in ("job_id", "queue_wait_ms", "retry_count") if k in ref})
            if "intel_analysis_id" in ref:
                fields["job_id"] = ref["intel_analysis_id"]
            if len(refs) > 1:
                fields["batch_size"] = len(refs)
    token = request_context.set(fields)
    try:
        with analysis_deadline(time.monotonic() + llm.settings.llm_timeout_seconds):
            return _traced_chat(llm, messages, trace=trace, max_tokens=max_tokens, response_format=response_format,
                                streaming=streaming, before_dispatch=before_dispatch)
    finally:
        request_context.reset(token)


def _traced_chat(
    llm: Any,
    messages: list[dict[str, str]],
    *,
    trace: ActivityTrace | None = None,
    max_tokens: int | None = None,
    response_format: dict | None = None,
    streaming: bool = True,
    before_dispatch=None,
) -> str:
    """Chat call used by background workers and the orchestrator.

    - ``LLMClient`` + trace → streaming path (real first-token milestone when
      the model actually produces content; falls back to the plain call when
      a model emits nothing over the stream, e.g. reasoning-only models).
    - ``LLMClient`` without trace → plain non-streaming call (unchanged).
    - Any user-provided client (tests/fakes) → call its ``chat`` directly.
    ``response_format`` (Structured Outputs) is passed through to LLMClient
    and ignored by plain fakes.
    """
    started = None

    def dispatch(is_streaming):
        nonlocal started
        if before_dispatch:
            before_dispatch()
        if trace:
            trace.sent(provider=_provider(llm), model=_model_name(llm), streaming=is_streaming)
            trace.model_call_started()
        started = time.monotonic()

    def first_token():
        trace.first_token((time.monotonic() - started) * 1000.0, streaming=True)

    if isinstance(llm, LLMClient) and trace and streaming:
        try:
            text = llm.chat_stream(
                messages, max_tokens=max_tokens, first_token_cb=first_token,
                response_format=response_format,
                call_started_cb=lambda: dispatch(True),
            )
        except LLMStreamEmpty:
            _record_stream_meta(llm, trace)
            log.info("model produced no stream content; falling back")
        except LLMTruncated:
            # the *real* termination signal still belongs in the trace even
            # though the answer cannot be used
            _record_stream_meta(llm, trace)
            raise
        else:
            _record_stream_meta(llm, trace)
            trace.mark("RESPONSE_RECEIVED")
            return text
    if isinstance(llm, LLMClient):
        try:
            callback = (lambda: dispatch(False)) if trace or before_dispatch else None
            text = llm.chat(messages, max_tokens=max_tokens, response_format=response_format,
                            call_started_cb=callback)
        except LLMTruncated:
            if trace:
                _record_stream_meta(llm, trace)
            raise
        if trace:
            _record_stream_meta(llm, trace)
    else:
        dispatch(False)
        text = llm.chat(messages)
    if trace:
        trace.mark("RESPONSE_RECEIVED")
    return text


def _record_stream_meta(llm: Any, trace: ActivityTrace) -> None:
    """Store the provider's real termination info (finish_reason/usage) once."""
    trace.stream_finished(
        finish_reason=getattr(llm, "last_finish_reason", None),
        prompt_tokens=_token_count(getattr(llm, "last_usage", None), "prompt_tokens"),
        completion_tokens=_token_count(getattr(llm, "last_usage", None), "completion_tokens"),
    )


def _provider(llm: Any) -> str | None:
    provider = getattr(getattr(llm, "settings", None), "llm_provider", None)
    return str(provider) if provider else None


def _model_name(llm: Any) -> str | None:
    model = getattr(llm, "model", None)
    return str(model) if model else None


def _token_count(usage: Any, field: str) -> int | None:
    value = getattr(usage, field, None) if usage is not None else None
    try:
        if value is None or isinstance(value, bool) or isinstance(value, float) and not value.is_integer():
            return None
        count = int(value)
        return count if count >= 0 else None
    except (TypeError, ValueError):
        return None
