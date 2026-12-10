"""Thin wrapper around the OpenAI-compatible local LLM (Ollama / Msty).

- Base URL / API key / model come from configuration only (MSTY_* env names
  remain accepted as aliases, so Msty setups keep working unchanged).
- Bounded timeouts, input sizes, and output tokens.
- Distinguishes timeouts / unavailability from context-length failures so the
  orchestrator can trim evidence and retry, and *detects truncated output*
  (finish_reason=length) instead of presenting a cut-off answer as complete.
- Structured Outputs (``response_format`` json_schema) are available to
  callers via ``response_format=...``; unsupported providers are classified
  with :class:`LLMStructuredUnsupported` so callers can fall back safely.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from functools import wraps

import httpx

from openai import APIConnectionError, APIStatusError, APITimeoutError, AsyncOpenAI, DefaultAsyncHttpxClient, OpenAI

from netagent.services.job_control import JobCancelled, JobTimedOut, bounded_timeout, checkpoint, current_job

from netagent.config import Settings


class LLMUnavailable(RuntimeError):
    """A temporary provider failure before any usable output."""

    retryable = True


class LLMTimeout(LLMUnavailable):
    """Generation timed out; the server may still be finishing it."""

    cooldown = True

    def __init__(self, message, *, phase=None, kind=None, partial=False, cooldown=True):
        super().__init__(message)
        self.phase = phase
        self.kind = kind
        self.retryable = not partial
        self.cooldown = cooldown


class LLMPermanentError(LLMUnavailable):
    """Repeating the same request cannot fix its configuration or result."""

    retryable = False


class LLMStreamInterrupted(LLMPermanentError):
    """The provider delivered partial output or omitted a completion signal."""


class LLMRateLimited(LLMUnavailable):
    """The provider rejected this attempt before generation."""


class LLMBusy(LLMUnavailable):
    """No request was sent: another generation or timeout cooldown is active."""


def _serialized(method):
    @wraps(method)
    def run(self, *args, **kwargs):
        self._ensure_runtime()
        if not self._generation_lock.acquire(blocking=False):
            raise LLMBusy("model generation already in progress")
        try:
            if time.monotonic() < self._cooldown_until:
                raise LLMBusy("model is cooling down after a timed-out request")
            return method(self, *args, **kwargs)
        except LLMTimeout as exc:
            if exc.cooldown:
                self._cooldown_until = time.monotonic() + self.settings.llm_timeout_cooldown_seconds
            raise
        finally:
            self._generation_lock.release()
    return run


class LLMContextTooLong(LLMPermanentError):
    """The prompt exceeded the model context; caller should trim and retry."""


class LLMStreamEmpty(RuntimeError):
    """The stream completed without any content delta (e.g. a reasoning-only
    model emitting nothing in ``delta.content``); callers may fall back to the
    non-streaming call."""


class LLMTruncated(LLMUnavailable):
    """Output was cut off by the token limit (finish_reason=length).

    A truncated response is NOT a complete answer: callers must not persist
    it as a successful analysis.
    """


class LLMStructuredUnsupported(LLMPermanentError):
    """The provider rejected response_format; security analysis fails closed
    rather than disabling its schema constraints."""


_CONTEXT_MARKERS = (
    "context length",
    "maximum context",
    "context_length_exceeded",
    "reduce the length",
    "too many tokens",
    "input length exceeds",
)

request_context = ContextVar("llm_request_context", default=None)
log = logging.getLogger("uvicorn.error.netagent.llm")
_analysis_deadline = ContextVar("analysis_deadline", default=float("inf"))


@contextmanager
def analysis_deadline(deadline):
    """All provider calls in one analysis share its remaining wall time."""
    token = _analysis_deadline.set(min(deadline, _analysis_deadline.get()))
    try:
        yield
    finally:
        _analysis_deadline.reset(token)


def _classify_provider_error(exc, phase, partial):
    # SDK messages can contain URLs, credentials, provider bodies and prompts.
    # Inspect known markers locally and expose only allowlisted diagnoses.
    cause = exc.__cause__ if isinstance(exc, APITimeoutError) else exc
    if isinstance(exc, (APITimeoutError, httpx.TimeoutException)):
        kind = type(cause).__name__ if isinstance(cause, httpx.TimeoutException) else "APITimeoutError"
        return LLMTimeout(f"{phase}: {kind}", phase=phase, kind=kind, partial=partial,
                          cooldown=not isinstance(cause, (httpx.ConnectTimeout, httpx.PoolTimeout)))
    if partial:
        return LLMStreamInterrupted("stream interrupted after partial output")
    if isinstance(exc, APIStatusError):
        status = exc.status_code
        if status == 429:
            error = LLMRateLimited("provider rate limit (HTTP 429)")
            retry_after = exc.response.headers.get("Retry-After", "")
            try:
                seconds = int(retry_after)
            except ValueError:
                try:
                    retry_at = parsedate_to_datetime(retry_after)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=timezone.utc)
                    seconds = (retry_at - datetime.now(timezone.utc)).total_seconds()
                except (ValueError, OverflowError, TypeError):
                    seconds = 0
            error.retry_after = max(0, min(600, seconds))
            return error
        if status >= 500 or status == 408:
            return LLMUnavailable(f"provider temporarily unavailable (HTTP {status})")
        if status in (400, 413, 422):
            message = str(exc).lower()
            if any(marker in message for marker in _CONTEXT_MARKERS):
                return LLMContextTooLong("input exceeds provider context length")
            if "response_format" in message or "json_schema" in message or "structured" in message:
                return LLMStructuredUnsupported("provider rejected structured output")
        return LLMPermanentError(f"provider rejected request (HTTP {status})")
    if isinstance(exc, (APIConnectionError, httpx.TransportError, ConnectionError)):
        return LLMUnavailable(f"{phase}: provider connection failure")
    return LLMPermanentError(f"{phase}: invalid provider response")


class LLMClient:
    _runtime_init_lock = threading.Lock()

    def _ensure_runtime(self):
        with self._runtime_init_lock:
            if not hasattr(self, "_metadata"):
                self._metadata = threading.local()
                self._generation_lock = threading.Lock()
                self._cooldown_until = 0.0

    @property
    def last_finish_reason(self):
        self._ensure_runtime()
        return getattr(self._metadata, "finish_reason", None)

    @last_finish_reason.setter
    def last_finish_reason(self, value):
        self._ensure_runtime()
        self._metadata.finish_reason = value

    @property
    def last_usage(self):
        self._ensure_runtime()
        return getattr(self._metadata, "usage", None)

    @last_usage.setter
    def last_usage(self, value):
        self._ensure_runtime()
        self._metadata.usage = value

    def _request_timeout(self):
        setup = bounded_timeout(self.settings.llm_connect_timeout_seconds)
        return httpx.Timeout(bounded_timeout(self.settings.llm_timeout_seconds),
                             connect=setup, write=setup, pool=setup)

    @property
    def cooldown_remaining(self):
        return max(0, self._cooldown_until - time.monotonic())

    @property
    def generation_in_progress(self) -> bool:
        return self._generation_lock.locked()

    def connection_status(self) -> dict:
        """Probe the model list for the worker or an explicit administrator check."""
        try:
            models = self._client.with_options(timeout=self.settings.llm_connect_timeout_seconds).models.list()
            present = any(item.id == self.model for item in models.data)
            status = {"ok": present, "detail": "ready" if present else "model_not_found"}
        except Exception as exc:
            status = {"ok": False, "detail": type(exc).__name__}
        self._probe = (time.monotonic(), status)
        return status

    def last_connection_status(self):
        observed = self._probe
        if observed is None:
            return {"ok": False, "detail": "unchecked"}
        at, status = observed
        age = round(time.monotonic() - at, 1)
        if age > 120:
            return {"ok": False, "detail": "stale", "age_seconds": age}
        return {**status, "age_seconds": age}

    def __init__(self, settings: Settings):
        self._settings = settings
        self._probe = None
        self._tls_context = httpx.create_ssl_context()
        self._client = OpenAI(base_url=settings.llm_base_url, api_key=settings.llm_api_key,
                              timeout=self._request_timeout(), max_retries=0)
        self.model = settings.llm_model
        self._ensure_runtime()

    def _generation_client(self):
        # A generation owns its socket pool and event loop. Cancellation closes
        # both on this worker before the generation lock is released.
        return AsyncOpenAI(base_url=self.settings.llm_base_url, api_key=self.settings.llm_api_key,
                           timeout=self._request_timeout(), max_retries=0,
                           http_client=DefaultAsyncHttpxClient(verify=self._tls_context))

    @property
    def settings(self) -> Settings:
        return self._settings

    def close(self) -> None:
        self._client.close()

    def chat(self, messages, max_tokens=None, *, response_format=None, call_started_cb=None) -> str:
        return self._generate(messages, max_tokens, response_format, False, None, call_started_cb)

    def chat_stream(self, messages, max_tokens=None, *, first_token_cb=None,
                    response_format=None, call_started_cb=None) -> str:
        return self._generate(messages, max_tokens, response_format, True, first_token_cb, call_started_cb)

    @_serialized
    def _generate(self, messages, max_tokens, response_format, stream, first_token_cb, call_started_cb):
        self.last_finish_reason = self.last_usage = None
        start = time.monotonic()
        job = current_job.get()
        deadline, deadline_kind = min(
            (start + self.settings.llm_timeout_seconds, "generation_deadline"),
            (_analysis_deadline.get(), "analysis_deadline"),
            (job.deadline if job else float("inf"), "job_deadline"),
            key=lambda budget: budget[0],
        )
        first = None
        input_chars = sum(len(message["content"]) for message in messages)
        status = "completed"
        timeout_type = timeout_phase = timeout_kind = None
        timing = {"dispatch": None, "headers": None, "chunk": None}

        def first_token():
            nonlocal first
            first = time.monotonic()
            if first_token_cb:
                first_token_cb()

        try:
            checkpoint()
            if input_chars > self.settings.llm_max_input_chars:
                raise LLMContextTooLong("input exceeds configured character budget")
            return asyncio.run(self._completion(messages, max_tokens, response_format, stream,
                                                first_token, call_started_cb, deadline, deadline_kind, timing))
        except Exception as exc:
            status = type(exc).__name__
            if isinstance(exc, LLMTimeout):
                timeout_type = str(exc)
                timeout_phase, timeout_kind = exc.phase, exc.kind
            elif isinstance(exc, JobTimedOut):
                timeout_type = timeout_kind = "job_deadline"
                timeout_phase = None
            raise
        finally:
            end = time.monotonic()
            usage = self.last_usage
            dispatch, headers, chunk = (timing[k] for k in ("dispatch", "headers", "chunk"))
            log.info("%s", json.dumps({
                "event": "llm_request", "provider": self.settings.llm_provider, "model": self.settings.llm_model,
                "job_id": job.job_id if job else None, **(request_context.get() or {}),
                "duration_ms": round((end - start) * 1000, 1), "streaming": stream,
                "dispatched": dispatch is not None,
                "request_ms": round((end - dispatch) * 1000, 1) if dispatch is not None else None,
                "headers_ms": round((headers - dispatch) * 1000, 1) if headers is not None else None,
                "first_chunk_ms": round((chunk - dispatch) * 1000, 1) if chunk is not None else None,
                "stream_ms": round((end - headers) * 1000, 1) if headers is not None else None,
                "first_token_ms": round((first - dispatch) * 1000, 1) if first is not None else None,
                "input_chars": input_chars,
                "input_tokens": getattr(usage, "prompt_tokens", None),
                "output_tokens": getattr(usage, "completion_tokens", None),
                "timeout_type": timeout_type, "timeout_phase": timeout_phase,
                "timeout_kind": timeout_kind, "status": status,
            }))

    async def _completion(self, messages, max_tokens, response_format, streaming,
                          first_token_cb, call_started_cb, deadline, deadline_kind, timing):
        s = self.settings
        kwargs = dict(model=s.llm_model, messages=messages, temperature=s.llm_temperature,
                      max_tokens=min(max_tokens or s.llm_max_output_tokens, s.llm_max_output_tokens),
                      stream=streaming)
        if response_format is not None:
            kwargs["response_format"] = response_format
        if streaming:
            kwargs["stream_options"] = {"include_usage": True}
        loop = asyncio.get_running_loop()
        end = loop.time() + deadline - time.monotonic()
        first_end = min(end, loop.time() + s.llm_first_content_timeout_seconds) if streaming else end
        job = current_job.get()
        task = asyncio.current_task()
        handle = None

        def check_cancel():
            nonlocal handle
            if job.cancel.is_set():
                task.cancel()
            else:
                handle = loop.call_later(0.1, check_cancel)

        if job:
            check_cancel()
        parts = []
        phase = "request"
        try:
            async with asyncio.timeout_at(first_end) as timer, self._generation_client() as client:
                checkpoint()
                if loop.time() >= first_end:
                    raise TimeoutError
                if call_started_cb:
                    call_started_cb()
                checkpoint()
                if loop.time() >= first_end:
                    raise TimeoutError
                timing["dispatch"] = time.monotonic()
                response = await client.chat.completions.create(**kwargs)
                if streaming:
                    phase = "first_token"
                    timing["headers"] = time.monotonic()
                    async with response:
                        async for chunk in response:
                            checkpoint()
                            if loop.time() >= timer.when():
                                raise TimeoutError
                            if timing["chunk"] is None:
                                timing["chunk"] = time.monotonic()
                            if getattr(chunk, "usage", None) is not None:
                                self.last_usage = chunk.usage
                            if not chunk.choices:
                                continue
                            choice = chunk.choices[0]
                            content = getattr(choice.delta, "content", None)
                            if self.last_finish_reason and (content or
                                    choice.finish_reason not in (None, self.last_finish_reason)):
                                raise LLMStreamInterrupted("provider sent data after a finish signal")
                            if choice.finish_reason:
                                self.last_finish_reason = choice.finish_reason
                            if isinstance(content, str) and content and (parts or content.strip()):
                                if not parts:
                                    timer.reschedule(end)
                                    phase = "stream"
                                    if first_token_cb:
                                        first_token_cb()
                                parts.append(content)
                else:
                    choice = response.choices[0]
                    self.last_usage = response.usage
                    self.last_finish_reason = choice.finish_reason
                    if isinstance(choice.message.content, str):
                        parts.append(choice.message.content)
                if loop.time() >= timer.when():
                    raise TimeoutError
        except asyncio.CancelledError:
            checkpoint()
            raise
        except TimeoutError:
            kind = "first_token_deadline" if first_end < end and not parts else deadline_kind
            if kind == "job_deadline":
                raise JobTimedOut("job deadline exceeded") from None
            raise LLMTimeout(f"{phase}: {kind.replace('_', ' ')} exceeded", phase=phase, kind=kind,
                             partial=bool(parts), cooldown=timing["dispatch"] is not None) from None
        except (LLMUnavailable, JobCancelled, JobTimedOut):
            raise
        except Exception as exc:
            raise _classify_provider_error(exc, phase, bool(parts)) from None
        finally:
            if handle is not None:
                handle.cancel()
        if self.last_finish_reason == "length":
            raise LLMTruncated("output truncated by the token limit (finish_reason=length)")
        if self.last_finish_reason != "stop":
            raise LLMStreamInterrupted("provider response lacks a successful finish signal")
        text = "".join(parts)
        if not text.strip():
            if streaming:
                raise LLMStreamEmpty("stream completed without content deltas")
            raise LLMPermanentError("provider returned no visible answer")
        return text

    # -- JSON extraction ------------------------------------------------------

    @staticmethod
    def extract_complete_json(text: str) -> dict | None:
        """Decode an intact object for analysis; never repair incomplete JSON."""
        text = text.strip()
        if text.startswith(("```json", "```")) and text.endswith("```"):
            text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        try:
            value = json.loads(text)
        except (ValueError, TypeError):
            return None
        return value if isinstance(value, dict) else None

    @staticmethod
    def extract_json(text: str) -> dict | None:
        """Best-effort extraction of the first JSON object from model output.

        Local models often wrap JSON in prose or code fences; this tolerates
        that without ever executing model output.

        Repair of *truncated* output is limited to the legacy orchestrator
        path; the analysis pipeline detects truncation upstream
        (:class:`LLMTruncated`) and never stores a repaired JSON as a
        complete analysis.
        """
        if not text:
            return None
        text = text.strip()
        # strip code fences
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
        start = text.find("{")
        if start == -1:
            return None
        # balanced-brace scan (ignoring braces inside strings)
        depth = 0
        in_str = False
        escape = False
        stack: list[str] = []
        string_start = start
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
                string_start = i
            elif ch == "{":
                depth += 1
                stack.append("}")
            elif ch == "[":
                stack.append("]")
            elif ch == "]":
                if stack and stack[-1] == "]":
                    stack.pop()
            elif ch == "}":
                depth -= 1
                if stack and stack[-1] == "}":
                    stack.pop()
                if depth == 0:
                    candidate = text[start:i + 1]
                    try:
                        parsed = json.loads(candidate)
                    except (json.JSONDecodeError, ValueError):
                        return None
                    return parsed if isinstance(parsed, dict) else None
        # Unbalanced (typically truncated by max_tokens): attempt a safe
        # repair — drop a dangling partial string / "key": prefix and any
        # trailing comma, then close open containers in reverse order.
        # Missing keys are filled by schema defaults.
        body = text[start:]
        if in_str:
            body = body[:string_start]
        body = body.rstrip()
        # Drop a dangling "key": (its value was cut off).
        while body.endswith(":"):
            body = body[:-1].rstrip()
            if body.endswith('"'):
                j = len(body) - 2
                while j >= 0:
                    if body[j] == '"' and body[j - 1: j] != "\\":
                        # skip escaped quotes
                        backslashes = 0
                        k = j - 1
                        while k >= 0 and body[k] == "\\":
                            backslashes += 1
                            k -= 1
                        if backslashes % 2 == 0:
                            break
                    j -= 1
                if j >= 0:
                    body = body[:j]
            body = body.rstrip().rstrip(",").rstrip()
        body = body.rstrip().rstrip(",")
        body += "".join(reversed(stack))
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
