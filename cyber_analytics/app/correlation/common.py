"""Shared helpers: time handling, camera/zone lookup, and the notable-event filter."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CameraRegistry, EventType, UserAccessProfile

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Security events worth showing on a timeline. Routine successes (login, heartbeat,
# normal video views) are left out; out-of-scope views are added back by the caller.
NOTABLE_EVENT_TYPES = {
    EventType.LOGIN_FAILED.value,
    EventType.PERMISSION_DENIED.value,
    EventType.BADGE_SWIPE.value,
    EventType.DEVICE_JOINED_VLAN.value,
    EventType.CAMERA_OFFLINE.value,
    EventType.CAMERA_TAMPER.value,
    EventType.DEVICE_MAC_CHANGED.value,
    EventType.NETWORK_ALERT.value,
    EventType.CAMERA_SYSLOG.value,
    EventType.VIDEO_DOWNLOAD.value,
    EventType.VIDEO_DELETE.value,
    EventType.ROLE_CHANGE.value,
}


def norm_ts(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def max_severity(values: list[str]) -> str:
    return max(values, key=lambda v: SEVERITY_ORDER.get(v, 0)) if values else "low"


def load_cameras(db: Session) -> dict[str, CameraRegistry]:
    return {c.camera_id: c for c in db.scalars(select(CameraRegistry))}


def load_profiles(db: Session) -> dict[str, UserAccessProfile]:
    return {p.user_id: p for p in db.scalars(select(UserAccessProfile))}


def zone_of(camera_id: str | None, cameras: dict[str, CameraRegistry], metadata: dict | None = None) -> str | None:
    if metadata and metadata.get("zone"):
        return str(metadata["zone"])
    cam = cameras.get(camera_id) if camera_id else None
    return cam.zone if cam else None


def is_out_of_scope(profile: UserAccessProfile | None, zone: str | None) -> bool:
    """True only when we know the user's zones AND the camera's zone, and they don't match."""
    if profile is None or zone is None:
        return False
    return zone not in (profile.authorized_zones or [])


def is_off_shift(profile: UserAccessProfile | None, ts: datetime) -> bool:
    if profile is None:
        return False
    start, end = profile.shift_start_hour, profile.shift_end_hour
    hour = norm_ts(ts).hour
    if start <= end:
        return not (start <= hour < end)
    return not (hour >= start or hour < end)  # overnight shift, e.g. 22 -> 6
