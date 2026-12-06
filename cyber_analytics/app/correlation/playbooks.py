"""Attack playbooks: multi-signal patterns across cyber and physical data.

Each playbook is a list of named conditions; all must hold inside the window for a hit.
Hits can be persisted as ``cyber_alerts`` (rule_id ``PB_*``) with de-duplication.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import is_out_of_scope, load_cameras, load_profiles, norm_ts, zone_of
from app.models import CyberAlert, EventType, PhysicalEvent, SecurityEvent

logger = logging.getLogger(__name__)

PHYSICAL_INTRUSION_TYPES = {"intrusion", "violence", "weapon", "tamper", "forced_entry", "loitering"}


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    severity: str
    description: str
    conditions: tuple[str, ...]


PLAYBOOKS: dict[str, Playbook] = {
    "PB_CAMERA_COMPROMISE": Playbook(
        "PB_CAMERA_COMPROMISE", "Camera compromise", "critical",
        "A camera goes dark while an unknown device joins its VLAN and someone logs in from an IP never seen for them.",
        ("Camera offline or tampering alert", "New device joined the camera's VLAN", "Login from a new IP"),
    ),
    "PB_CREDENTIAL_MISUSE_ON_SITE": Playbook(
        "PB_CREDENTIAL_MISUSE_ON_SITE", "Credential misuse with physical presence", "high",
        "A user fails to log in, badges into a zone, and the AI flags activity on that zone's camera.",
        ("Failed login by user", "Badge swipe into zone by same user", "AI event on a camera in that zone"),
    ),
    "PB_INSIDER_EXFILTRATION": Playbook(
        "PB_INSIDER_EXFILTRATION", "Insider footage exfiltration", "high",
        "A user downloads several clips from zones they are not assigned to.",
        ("Repeated downloads", "Footage is outside the user's assigned zones"),
    ),
    "PB_UNBADGED_ENTRY": Playbook(
        "PB_UNBADGED_ENTRY", "Unbadged entry into restricted zone", "high",
        "The AI sees an intrusion in a restricted zone with no badge swipe into it beforehand.",
        ("AI intrusion event in a restricted zone", "No badge swipe into that zone beforehand"),
    ),
}


def _cond(name: str, met: bool, evidence: Any = None) -> dict[str, Any]:
    return {"condition": name, "met": met, "evidence": evidence}


def _hit(pb: Playbook, *, camera: str | None, zone: str | None, user: str | None,
         conds: list[dict], first: datetime, last: datetime, narrative: str) -> dict[str, Any]:
    return {
        "playbook_id": pb.id, "name": pb.name, "severity": pb.severity,
        "camera_id": camera, "zone": zone, "user_id": user,
        "conditions": conds, "first_seen": first.isoformat(), "last_seen": last.isoformat(),
        "narrative": narrative, "key": f"{pb.id}:{camera or '-'}:{zone or '-'}:{user or '-'}",
    }


def _camera_compromise(db: Session, now: datetime, since: datetime, cams: dict) -> list[dict]:
    pb = PLAYBOOKS["PB_CAMERA_COMPROMISE"]
    events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.timestamp >= since)))
    alerts = list(db.scalars(select(CyberAlert).where(
        CyberAlert.created_at >= since, CyberAlert.rule_id == "RULE_CAMERA_TAMPERING")))
    hits = []
    for cam in cams.values():
        offline = [e for e in events if e.event_type == EventType.CAMERA_OFFLINE.value and e.camera_id == cam.camera_id]
        tamper = [a for a in alerts if a.camera_id == cam.camera_id]
        joined = [e for e in events if e.event_type == EventType.DEVICE_JOINED_VLAN.value
                  and ((e.event_metadata or {}).get("vlan") == cam.vlan or e.camera_id == cam.camera_id)]
        new_ip_logins = []
        for e in events:
            if e.event_type != EventType.LOGIN_SUCCESS.value or not e.user_id:
                continue
            seen_before = db.scalar(select(SecurityEvent.id).where(
                SecurityEvent.user_id == e.user_id, SecurityEvent.ip_address == e.ip_address,
                SecurityEvent.timestamp < since, SecurityEvent.success.is_(True)).limit(1))
            if seen_before is None:
                new_ip_logins.append(e)
        conds = [
            _cond(pb.conditions[0], bool(offline or tamper), len(offline) + len(tamper)),
            _cond(pb.conditions[1], bool(joined), len(joined)),
            _cond(pb.conditions[2], bool(new_ip_logins), [e.user_id for e in new_ip_logins][:5]),
        ]
        if all(c["met"] for c in conds):
            stamps = [norm_ts(x.timestamp) for x in offline + joined + new_ip_logins] + [norm_ts(a.created_at) for a in tamper]
            hits.append(_hit(pb, camera=cam.camera_id, zone=cam.zone, user=new_ip_logins[0].user_id, conds=conds,
                             first=min(stamps), last=max(stamps),
                             narrative=f"{cam.camera_id} ({cam.zone}) went offline, a new device appeared on {cam.vlan}, "
                                       f"and {new_ip_logins[0].user_id} logged in from a never-before-seen IP."))
    return hits


def _credential_misuse(db: Session, now: datetime, since: datetime, cams: dict) -> list[dict]:
    pb = PLAYBOOKS["PB_CREDENTIAL_MISUSE_ON_SITE"]
    events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.timestamp >= since)))
    phys = list(db.scalars(select(PhysicalEvent).where(PhysicalEvent.timestamp >= since)))
    hits = []
    for user in {e.user_id or e.username_attempted for e in events if e.event_type == EventType.LOGIN_FAILED.value} - {None}:
        failed = [e for e in events if e.event_type == EventType.LOGIN_FAILED.value and (e.user_id or e.username_attempted) == user]
        for sw in (e for e in events if e.event_type == EventType.BADGE_SWIPE.value and e.user_id == user):
            zone = zone_of(sw.camera_id, cams, sw.event_metadata)
            ai = [p for p in phys if (p.zone or zone_of(p.camera_id, cams)) == zone and zone]
            conds = [_cond(pb.conditions[0], True, len(failed)), _cond(pb.conditions[1], bool(zone), zone),
                     _cond(pb.conditions[2], bool(ai), [p.event_type for p in ai][:5])]
            if all(c["met"] for c in conds):
                stamps = [norm_ts(x.timestamp) for x in failed + [sw] + ai]
                hits.append(_hit(pb, camera=ai[0].camera_id, zone=zone, user=user, conds=conds,
                                 first=min(stamps), last=max(stamps),
                                 narrative=f"{user} failed to log in, badged into {zone}, and the AI flagged "
                                           f"{ai[0].event_type} on {ai[0].camera_id}."))
                break
    return hits


def _insider_exfil(db: Session, now: datetime, since: datetime, cams: dict) -> list[dict]:
    pb = PLAYBOOKS["PB_INSIDER_EXFILTRATION"]
    profiles = load_profiles(db)
    by_user: dict[str, list[SecurityEvent]] = {}
    for e in db.scalars(select(SecurityEvent).where(
            SecurityEvent.timestamp >= since, SecurityEvent.event_type == EventType.VIDEO_DOWNLOAD.value)):
        if e.user_id and is_out_of_scope(profiles.get(e.user_id), zone_of(e.camera_id, cams, e.event_metadata)):
            by_user.setdefault(e.user_id, []).append(e)
    hits = []
    for user, evs in by_user.items():
        conds = [_cond(pb.conditions[0], len(evs) >= settings.insider_mass_download_threshold, len(evs)),
                 _cond(pb.conditions[1], True, sorted({zone_of(e.camera_id, cams, e.event_metadata) or "?" for e in evs}))]
        if all(c["met"] for c in conds):
            stamps = [norm_ts(e.timestamp) for e in evs]
            hits.append(_hit(pb, camera=None, zone=None, user=user, conds=conds, first=min(stamps), last=max(stamps),
                             narrative=f"{user} downloaded {len(evs)} clips from zones outside their assignment."))
    return hits


def _unbadged_entry(db: Session, now: datetime, since: datetime, cams: dict) -> list[dict]:
    pb = PLAYBOOKS["PB_UNBADGED_ENTRY"]
    restricted_zones = {c.zone for c in cams.values() if c.restricted}
    swipes = list(db.scalars(select(SecurityEvent).where(
        SecurityEvent.event_type == EventType.BADGE_SWIPE.value,
        SecurityEvent.timestamp >= since - timedelta(seconds=settings.correlation_window_seconds))))
    hits = []
    for p in db.scalars(select(PhysicalEvent).where(PhysicalEvent.timestamp >= since)):
        zone = p.zone or zone_of(p.camera_id, cams)
        if p.event_type not in PHYSICAL_INTRUSION_TYPES or zone not in restricted_zones:
            continue
        pts = norm_ts(p.timestamp)
        badged = [s for s in swipes if zone_of(s.camera_id, cams, s.event_metadata) == zone
                  and timedelta(0) <= pts - norm_ts(s.timestamp) <= timedelta(seconds=settings.correlation_window_seconds)]
        conds = [_cond(pb.conditions[0], True, p.event_type), _cond(pb.conditions[1], not badged, len(badged))]
        if all(c["met"] for c in conds):
            hits.append(_hit(pb, camera=p.camera_id, zone=zone, user=None, conds=conds, first=pts, last=pts,
                             narrative=f"{p.event_type} seen on {p.camera_id} in restricted zone {zone} with no badge swipe beforehand."))
    return hits


_EVALUATORS: list[Callable[..., list[dict]]] = [_camera_compromise, _credential_misuse, _insider_exfil, _unbadged_entry]


def evaluate_playbooks(db: Session, *, now: datetime | None = None, window_seconds: int | None = None,
                       persist: bool = False) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    window = timedelta(seconds=window_seconds or settings.playbook_window_seconds)
    since, cams = now - window, load_cameras(db)
    hits: list[dict] = []
    for fn in _EVALUATORS:
        hits.extend(fn(db, now, since, cams))
    if persist:
        for h in hits:
            h["alert_created"] = _persist(db, h, now, window)
    return hits


def _persist(db: Session, hit: dict, now: datetime, window: timedelta) -> bool:
    """Create one alert per hit key per window. Returns True if a new alert was written."""
    recent = db.scalars(select(CyberAlert).where(
        CyberAlert.rule_id == hit["playbook_id"], CyberAlert.created_at >= now - window))
    if any((a.raw_evidence or {}).get("key") == hit["key"] for a in recent):
        return False
    db.add(CyberAlert(
        rule_id=hit["playbook_id"], severity=hit["severity"], status="open",
        entity_type="camera" if hit["camera_id"] else "user",
        entity_id=hit["camera_id"] or hit["user_id"] or "unknown",
        user_id=hit["user_id"], camera_id=hit["camera_id"], confidence=0.95,
        explanation=f"{hit['name']}: {hit['narrative']}",
        raw_evidence={"key": hit["key"], "conditions": hit["conditions"], "zone": hit["zone"]},
        created_at=now,
    ))
    db.commit()
    return True


def run_playbooks_safely(db: Session) -> None:
    """Hook for ingest paths: never let a playbook failure break event logging."""
    try:
        evaluate_playbooks(db, persist=True)
    except Exception:  # pragma: no cover - defensive
        db.rollback()
        logger.exception("playbook evaluation failed")
