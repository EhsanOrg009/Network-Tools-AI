"""Event-time identity for one local EVE input and explicitly named sensors."""

from dataclasses import dataclass
from datetime import datetime

from .policy import Policy, address, digest

GROUP_POLICY_ID = "suricata-eve"
GROUP_POLICY_VERSION = 1


@dataclass(frozen=True)
class GroupIdentity:
    fingerprint: str
    scope: str
    window_start: int
    window_end: int
    archive_at: int
    timely: bool
    sensor: str | None
    ingress: str | None
    direction: str | None
    src_ip: str | None
    dest_ip: str | None
    proto: str | None
    app_proto: str | None
    src_port: int | None
    dest_port: int | None
    observed: float | None
    flow: str | None
    pair: str | None


def group_identity(aid: int, alert: dict, policy: Policy, now: float) -> GroupIdentity:
    src, dest = address(alert.get("src_ip")), address(alert.get("dest_ip"))
    proto = (alert.get("proto") or "").upper() or None
    app = (alert.get("app_proto") or "").lower() or None
    sig = alert.get("signature_id")
    sensor, ingress = alert.get("sensor"), alert.get("ingress")
    direction = alert.get("direction")
    if direction not in {"inbound", "outbound", "to_server", "to_client"}:
        direction = None
    epoch = alert.get("ts_epoch")
    if epoch is not None and alert.get("ts"):
        # Legacy raw storage accepts local timestamps. A cross-sensor time
        # comparison requires an explicit offset or a numeric Unix timestamp.
        try:
            if datetime.fromisoformat(alert["ts"]).tzinfo is None:
                epoch = None
        except (TypeError, ValueError):
            epoch = None
    window = policy.window_seconds
    start = int((epoch if epoch is not None else now) // window) * window
    end = start + window
    archive_at = end + policy.late_grace_seconds
    timely = epoch is not None and epoch <= now + policy.late_grace_seconds and now < archive_at
    scope = "pair"
    if sig in policy.flow_signatures:
        scope = "flow"
    elif sig in policy.host_signatures:
        scope = "host"
    flow = alert.get("flow_identity", alert.get("flow_id"))
    flow_key = str(flow) if flow is not None else None
    src_port, dest_port = alert.get("src_port"), alert.get("dest_port")
    pair = digest([src, src_port, dest, dest_port, proto]) if src and dest and proto else None
    if proto not in ("TCP", "UDP", "SCTP") or scope == "host":
        src_port = dest_port = None
    elif scope == "pair":
        if direction == "to_client":
            dest_port = None
        else:
            src_port = None
    identity = [
        GROUP_POLICY_ID,
        GROUP_POLICY_VERSION,
        scope,
        window,
        policy.late_grace_seconds,
        sensor,
        ingress,
        direction,
        src,
        proto,
        app,
        alert.get("generator_id"),
        sig,
        alert.get("category"),
    ]
    if scope != "host":
        identity.extend([dest, src_port, dest_port])
    if scope == "flow":
        identity.extend([flow_key, alert.get("community_id")])
    if (
        not src
        or not sig
        or not proto
        or epoch is None
        or (scope != "host" and not dest)
        or (scope == "flow" and flow_key is None)
    ):
        scope = "isolated"
        identity.append(["alert", aid])
    if not timely:
        # A late batch cannot modify a previously archived group.
        receipt = int(now // window) * window
        identity.append(["late", receipt])
        archive_at = receipt + window
    return GroupIdentity(
        digest(identity),
        scope,
        start,
        end,
        archive_at,
        timely,
        sensor,
        ingress,
        direction,
        src,
        dest if scope != "host" else None,
        proto,
        app,
        src_port,
        dest_port,
        epoch,
        flow_key,
        pair,
    )
