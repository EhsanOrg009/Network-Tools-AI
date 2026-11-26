"""Validated, bounded policies. A sensor observation has no implicit direction."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Mode = Literal["disabled", "shadow", "enforced"]
Scope = Literal["pair", "flow", "host"]
Sid = Annotated[int, Field(strict=True, ge=1, le=4294967295)]


class Definition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Policy(Definition):
    window_seconds: int = Field(900, ge=10, le=86400)
    late_grace_seconds: int = Field(120, ge=0, le=3600)
    max_samples: int = Field(10, ge=1, le=20)
    max_severity: int = Field(2, ge=1, le=255)
    cooldown_seconds: int = Field(1800, ge=0, le=86400)
    thresholds: list[Annotated[int, Field(ge=2, le=1000000)]] = Field(
        default_factory=lambda: [10, 50, 100], max_length=12
    )
    escalation_override: bool = True
    correlation_enabled: bool = False
    flow_signatures: list[Sid] = Field(default_factory=list, max_length=64)
    host_signatures: list[Sid] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def distinct(self):
        if self.thresholds != sorted(set(self.thresholds)):
            raise ValueError("thresholds must be strictly increasing")
        if set(self.host_signatures) & set(self.flow_signatures):
            raise ValueError("a signature may only use one grouping scope")
        return self


class Rule(Definition):
    rule_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")
    version: int = Field(ge=1, le=1000000)
    title: str = Field(min_length=1, max_length=120)
    kind: Literal["threshold", "sequence", "cooccurrence", "escalation"]
    window_seconds: int = Field(900, ge=10, le=86400)
    minimum: int = Field(2, ge=2, le=16)
    max_severity: int = Field(2, ge=1, le=255)
    signatures: list[Sid] = Field(default_factory=list, max_length=16)
    subsequent: list[Sid] = Field(default_factory=list, max_length=16)
    recovery_signatures: list[Sid] = Field(default_factory=list, max_length=16)
    direction: Literal["inbound", "outbound", "to_server", "to_client"] | None = None
    reopen: bool = True
    enabled: bool = True

    @model_validator(mode="after")
    def predicates(self):
        if self.kind == "sequence":
            if not self.signatures or not self.subsequent or set(self.signatures) & set(self.subsequent):
                raise ValueError("a sequence needs two disjoint signature sets")
            if self.minimum != 2:
                raise ValueError("a sequence has exactly two stages")
        elif self.subsequent:
            raise ValueError("subsequent applies only to a sequence")
        if self.recovery_signatures and (
            not self.signatures
            or set(self.recovery_signatures) & (set(self.signatures) | set(self.subsequent))
        ):
            raise ValueError("recovery requires disjoint explicit positive and recovery signatures")
        if self.kind == "threshold" and self.recovery_signatures and len(self.signatures) != 1:
            raise ValueError("a repeated-signature recovery rule needs exactly one positive signature")
        return self


BUILTINS = (
    Rule(
        rule_id="critical-repeat",
        version=1,
        title="تکرار هشدار بحرانی میان دو میزبان",
        kind="threshold",
        minimum=5,
        max_severity=1,
    ),
    Rule(
        rule_id="related-indicators",
        version=1,
        title="چند نشانگر امنیتی میان دو میزبان",
        kind="cooccurrence",
        minimum=3,
    ),
)


def digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


def address(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def subject_column(kind: str) -> str:
    return {"GROUP": "alert_groups", "INCIDENT": "incidents"}[kind]
