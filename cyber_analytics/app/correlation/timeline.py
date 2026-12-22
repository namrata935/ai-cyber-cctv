"""Unified incident timeline: fuses security events, cyber alerts and AI physical events
into per-story clusters ("badge swipe -> failed login -> motion on camera 3")."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import (
    NOTABLE_EVENT_TYPES,
    is_out_of_scope,
    load_cameras,
    load_profiles,
    max_severity,
    norm_ts,
    zone_of,
)
from app.models import CyberAlert, EventType, PhysicalEvent, SecurityEvent

_EVENT_SEVERITY = {
    "LOGIN_FAILED": "medium",
    "PERMISSION_DENIED": "medium",
    "BADGE_SWIPE": "low",
    "DEVICE_JOINED_VLAN": "high",
    "CAMERA_OFFLINE": "high",
    "CAMERA_TAMPER": "critical",
    "DEVICE_MAC_CHANGED": "critical",
    "NETWORK_ALERT": "high",
    "CAMERA_SYSLOG": "medium",
    "VIDEO_DOWNLOAD": "medium",
    "VIDEO_DELETE": "high",
    "ROLE_CHANGE": "high",
    "VIDEO_VIEW": "medium",
}

_EVENT_TITLE = {
    "LOGIN_FAILED": "Failed login",
    "PERMISSION_DENIED": "Permission denied",
    "BADGE_SWIPE": "Badge swipe",
    "DEVICE_JOINED_VLAN": "New device joined camera VLAN",
    "CAMERA_OFFLINE": "Camera went offline",
    "CAMERA_TAMPER": "Camera video tampered",
    "DEVICE_MAC_CHANGED": "Device MAC changed (possible ARP spoofing)",
    "NETWORK_ALERT": "IDS alert on camera network",
    "CAMERA_SYSLOG": "Camera reported a change",
    "VIDEO_DOWNLOAD": "Video downloaded",
    "VIDEO_DELETE": "Video deleted",
    "ROLE_CHANGE": "Role changed",
    "VIDEO_VIEW": "Viewed footage outside assigned zones",
}


@dataclass
class TimelineEntry:
    id: str
    timestamp: datetime
    domain: str  # "cyber" | "physical" | "access"
    kind: str
    title: str
    detail: str
    severity: str
    camera_id: str | None = None
    zone: str | None = None
    user_id: str | None = None
    ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


@dataclass
class Story:
    id: str
    start: datetime
    end: datetime
    severity: str
    cross_domain: bool
    headline: str
    users: list[str]
    cameras: list[str]
    zones: list[str]
    entries: list[TimelineEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_seconds": int((self.end - self.start).total_seconds()),
            "severity": self.severity,
            "cross_domain": self.cross_domain,
            "headline": self.headline,
            "users": self.users,
            "cameras": self.cameras,
            "zones": self.zones,
            "entries": [e.to_dict() for e in self.entries],
        }


def collect_entries(db: Session, since: datetime, until: datetime | None = None) -> list[TimelineEntry]:
    until = until or datetime.now(timezone.utc) + timedelta(minutes=1)
    cameras = load_cameras(db)
    profiles = load_profiles(db)
    entries: list[TimelineEntry] = []

    for ev in db.scalars(
        select(SecurityEvent).where(SecurityEvent.timestamp >= since, SecurityEvent.timestamp <= until)
    ):
        meta = ev.event_metadata or {}
        zone = zone_of(ev.camera_id, cameras, meta)
        notable = ev.event_type in NOTABLE_EVENT_TYPES
        if ev.event_type == EventType.VIDEO_VIEW.value and is_out_of_scope(profiles.get(ev.user_id or ""), zone):
            notable = True
        if not notable:
            continue
        who = ev.user_id or ev.username_attempted or "unknown"
        where = f" on {ev.camera_id}" if ev.camera_id else ""
        door = f" at {meta['door']}" if meta.get("door") else ""
        entries.append(
            TimelineEntry(
                id=f"ev-{ev.id}",
                timestamp=norm_ts(ev.timestamp),
                domain="access" if ev.event_type == EventType.BADGE_SWIPE.value else "cyber",
                kind=ev.event_type,
                title=_EVENT_TITLE.get(ev.event_type, ev.event_type),
                detail=f"{who}{where}{door}" + (f" (zone {zone})" if zone else ""),
                severity=_EVENT_SEVERITY.get(ev.event_type, "low"),
                camera_id=ev.camera_id,
                zone=zone,
                user_id=ev.user_id or ev.username_attempted,
                ref=str(ev.id),
            )
        )

    for al in db.scalars(
        select(CyberAlert).where(CyberAlert.created_at >= since, CyberAlert.created_at <= until)
    ):
        entries.append(
            TimelineEntry(
                id=f"al-{al.id}",
                timestamp=norm_ts(al.created_at),
                domain="cyber",
                kind=al.rule_id,
                title=f"Alert: {al.rule_id}",
                detail=al.explanation,
                severity=al.severity,
                camera_id=al.camera_id,
                zone=zone_of(al.camera_id, cameras),
                user_id=al.user_id,
                ref=str(al.id),
            )
        )

    for pe in db.scalars(
        select(PhysicalEvent).where(PhysicalEvent.timestamp >= since, PhysicalEvent.timestamp <= until)
    ):
        entries.append(
            TimelineEntry(
                id=f"pe-{pe.id}",
                timestamp=norm_ts(pe.timestamp),
                domain="physical",
                kind=pe.event_type,
                title=f"{pe.event_type.replace('_', ' ').capitalize()} detected on {pe.camera_id}",
                detail=pe.description or f"AI confidence {pe.score:.0%}",
                severity=pe.severity,
                camera_id=pe.camera_id,
                zone=pe.zone or zone_of(pe.camera_id, cameras),
                ref=pe.incident_ref or str(pe.id),
            )
        )

    entries.sort(key=lambda e: e.timestamp)
    return entries


def _linked(a: TimelineEntry, b: TimelineEntry) -> bool:
    return bool(
        (a.camera_id and a.camera_id == b.camera_id)
        or (a.zone and a.zone == b.zone)
        or (a.user_id and a.user_id == b.user_id)
    )


def build_stories(entries: list[TimelineEntry], gap_seconds: int | None = None) -> list[Story]:
    """Cluster time-ordered entries: two entries join a story when they share a camera, zone
    or user and are within ``gap_seconds`` of an entry already in it."""
    gap = timedelta(seconds=gap_seconds or settings.story_gap_seconds)
    clusters: list[list[TimelineEntry]] = []
    for e in entries:  # already sorted ascending
        joined: list[list[TimelineEntry]] = [
            c for c in clusters if any(e.timestamp - m.timestamp <= gap and _linked(e, m) for m in c)
        ]
        if not joined:
            clusters.append([e])
            continue
        merged = joined[0]
        for other in joined[1:]:  # an entry can bridge two clusters
            merged.extend(other)
            clusters.remove(other)
        merged.append(e)
        merged.sort(key=lambda x: x.timestamp)

    stories: list[Story] = []
    for c in clusters:
        domains = {e.domain for e in c}
        cross = ("physical" in domains) and bool(domains - {"physical"})
        sid = hashlib.sha1(c[0].id.encode()).hexdigest()[:10]
        stories.append(
            Story(
                id=f"STORY-{sid}",
                start=c[0].timestamp,
                end=c[-1].timestamp,
                severity=max_severity([e.severity for e in c]),
                cross_domain=cross,
                headline=" → ".join(_short(e) for e in _dedupe_kinds(c)),
                users=sorted({e.user_id for e in c if e.user_id}),
                cameras=sorted({e.camera_id for e in c if e.camera_id}),
                zones=sorted({e.zone for e in c if e.zone}),
                entries=c,
            )
        )
    stories.sort(key=lambda s: s.end, reverse=True)
    return stories


def _dedupe_kinds(c: list[TimelineEntry]) -> list[TimelineEntry]:
    seen: set[str] = set()
    out: list[TimelineEntry] = []
    for e in c:
        if e.kind not in seen:
            seen.add(e.kind)
            out.append(e)
    return out


def _short(e: TimelineEntry) -> str:
    return e.title.replace("Alert: ", "").lower() if e.domain != "physical" else e.title.split(" detected")[0].lower() + (
        f" ({e.camera_id})" if e.camera_id else ""
    )
