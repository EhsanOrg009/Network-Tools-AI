"""Safe Data Retention and Housekeeping Engine.

Provides dry-run previews, bounded batch execution, and strict preservation of
security evidence (alerts, alert-class raw events, audit logs).
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any

from netagent.database import Database

log = logging.getLogger("netagent.retention")


class ProtectedDataError(ValueError):
    """Raised when an operation attempts to delete permanently protected evidence."""
    pass


@dataclass
class RetentionPolicy:
    """Configurable retention thresholds."""
    keep_non_alert_events_days: int | None = None  # None = disabled (safe default)
    keep_metric_samples_days: int | None = 30
    keep_finished_background_jobs_days: int | None = 14
    keep_ai_activity_records: int | None = 1000
    keep_screenshot_artifacts_days: int | None = None
    batch_size: int = 500
    max_batches: int = 1
    dry_run: bool = True
    confirmed: bool = False

    def __post_init__(self):
        for name in ("keep_non_alert_events_days", "keep_metric_samples_days", "keep_finished_background_jobs_days",
                     "keep_screenshot_artifacts_days"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or not 1 <= value <= 3650):
                raise ValueError(f"{name} must be null or an integer between 1 and 3650")
        if self.keep_ai_activity_records is not None and (type(self.keep_ai_activity_records) is not int or not 1 <= self.keep_ai_activity_records <= 10000):
            raise ValueError("keep_ai_activity_records must be null or an integer between 1 and 10000")
        if type(self.batch_size) is not int or not 1 <= self.batch_size <= 2000 or type(self.max_batches) is not int or not 1 <= self.max_batches <= 10:
            raise ValueError("cleanup batch_size=1..2000 and max_batches=1..10 are required")
        if type(self.dry_run) is not bool or type(self.confirmed) is not bool:
            raise ValueError("dry_run and confirmed must be explicit booleans")


class RetentionManager:
    """Coordinates preview and bounded housekeeping runs."""

    def __init__(self, db: Database):
        self.db = db

    _SAFETY = {
        "alerts_preserved": True, "alert_raw_evidence_preserved": True,
        "alert_flow_context_preserved": True, "admin_audit_preserved": True,
        "referenced_and_security_ai_activity_preserved": True,
        "investigation_jobs_preserved": True, "delivery_receipts_preserved": True,
    }

    def _counts(self, policy: RetentionPolicy, now_epoch: float | None = None):
        counts = self.db.preview_retention_counts(
            keep_non_alert_events_days=policy.keep_non_alert_events_days,
            keep_metric_samples_days=policy.keep_metric_samples_days,
            keep_background_jobs_days=policy.keep_finished_background_jobs_days,
            keep_ai_activity_records=policy.keep_ai_activity_records, now_epoch=now_epoch,
        )
        if policy.keep_screenshot_artifacts_days is not None:
            cutoff = (now_epoch if now_epoch is not None else time.time()) - policy.keep_screenshot_artifacts_days * 86400
            counts["eligible_screenshot_artifacts"] = self.db.count_expired_screenshots(cutoff)
        return counts

    def preview(self, policy: RetentionPolicy) -> dict[str, Any]:
        """Preview how many rows are eligible for retention without deleting anything."""
        counts = self._counts(policy)
        return {
            "dry_run": True,
            "policy": asdict(policy),
            "preview_counts": counts,
            "max_rows_per_category": policy.batch_size * policy.max_batches,
            "safety_guarantees": dict(self._SAFETY),
        }

    def execute(self, policy: RetentionPolicy, *, actor: str = "admin") -> dict[str, Any]:
        """Executes bounded retention cleanup. Requires explicit confirmation."""
        if not policy.confirmed or policy.dry_run:
            return self.preview(policy)
        started = time.monotonic()
        now_epoch = time.time()
        run_id = uuid.uuid4().hex

        deleted: dict[str, int] = {
            "non_alert_events": 0,
            "metric_samples": 0,
            "finished_jobs": 0,
            "ai_activity_pruned": 0,
        }

        options = {"batch_size": policy.batch_size, "max_batches": policy.max_batches, "now_epoch": now_epoch}
        try:
            # Deletions, category counts, and successful administrative audit
            # are one finite transaction. A crash cannot leave an unaudited
            # partial cleanup; the next request can safely continue remaining rows.
            with self.db.transaction():
                before = self._counts(policy, now_epoch)
                if policy.keep_non_alert_events_days is not None:
                    deleted["non_alert_events"] = self.db.purge_non_alert_events(policy.keep_non_alert_events_days, **options)
                if policy.keep_metric_samples_days is not None:
                    deleted["metric_samples"] = self.db.purge_metric_samples(policy.keep_metric_samples_days, **options)
                if policy.keep_finished_background_jobs_days is not None:
                    deleted["finished_jobs"] = self.db.purge_finished_background_jobs(policy.keep_finished_background_jobs_days, **options)
                if policy.keep_ai_activity_records is not None:
                    deleted["ai_activity_pruned"] = self.db.prune_ai_activity(
                        keep=policy.keep_ai_activity_records, batch_size=policy.batch_size, max_batches=policy.max_batches,
                    )
                if policy.keep_screenshot_artifacts_days is not None:
                    cutoff = now_epoch - policy.keep_screenshot_artifacts_days * 86400
                    deleted["screenshot_artifacts"] = self.db.purge_expired_screenshots(
                        cutoff, min(32, policy.batch_size * policy.max_batches),
                    )
                remaining = self._counts(policy, now_epoch)
                self.db.record_audit(
                    actor=actor, action="retention_cleanup", target="database", outcome="ok",
                    detail=json.dumps({"run_id": run_id, "policy": asdict(policy), "deleted": deleted,
                                       "remaining": remaining}, ensure_ascii=False),
                )
        except Exception as exc:
            log.exception("retention run %s rolled back", run_id)
            try:
                self.db.record_audit(actor=actor, action="retention_cleanup", target="database", outcome="error",
                                     detail=json.dumps({"run_id": run_id, "rolled_back": True,
                                                        "error": f"{type(exc).__name__}: {exc}"[:500]}, ensure_ascii=False))
            except Exception:
                log.exception("failed to persist retention failure audit")
            raise

        return {
            "dry_run": False,
            "confirmed": True,
            "policy": asdict(policy),
            "deleted": deleted,
            "run_id": run_id,
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
            "preview_counts": before,
            "remaining_counts": remaining,
            "more_eligible": any(value > 0 for key, value in remaining.items() if key.startswith("eligible_")),
            "max_rows_per_category": policy.batch_size * policy.max_batches,
            "safety_guarantees": dict(self._SAFETY),
        }
