"""Risk scores (0-100) per user, camera and zone, fusing cyber and physical signals.

Every alert/event becomes a *contribution* with a weight that decays with age. An entity's
score is the sum of its contributions; if it has both a cyber and a physical contribution
within ``correlation_window_seconds`` of each other the sum is multiplied (default x1.5).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import load_cameras, norm_ts, zone_of
from app.models import CyberAlert, EventType, PhysicalEvent, SecurityEvent

_ALERT_WEIGHT = {"critical": 30.0, "high": 20.0, "medium": 10.0, "low": 4.0}
_PHYSICAL_WEIGHT = {"critical": 30.0, "high": 22.0, "medium": 12.0, "low": 5.0}
_EVENT_WEIGHT = {
    EventType.LOGIN_FAILED.value: 2.0,
    EventType.PERMISSION_DENIED.value: 4.0,
    EventType.DEVICE_JOINED_VLAN.value: 12.0,
    EventType.CAMERA_OFFLINE.value: 12.0,
    EventType.VIDEO_DELETE.value: 8.0,
}


@dataclass
class Contribution:
    ts: datetime
    domain: str  # "cyber" | "physical"
    weight: float  # already decayed
    label: str
    user: str | None
    camera: str | None
    zone: str | None


def band(score: float) -> str:
    return "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"


def _decay(age_seconds: float) -> float:
    half_life = settings.risk_half_life_hours * 3600
    return 0.5 ** (max(age_seconds, 0.0) / half_life)


def collect_contributions(db: Session, now: datetime, hours: int) -> list[Contribution]:
    since = now - timedelta(hours=hours)
    cameras = load_cameras(db)
    out: list[Contribution] = []

    for al in db.scalars(select(CyberAlert).where(CyberAlert.created_at >= since)):
        status_factor = 0.3 if al.status == "resolved" else 1.0
        w = _ALERT_WEIGHT.get(al.severity, 4.0) * max(min(al.confidence, 1.0), 0.1) * status_factor
        ts = norm_ts(al.created_at)
        out.append(
            Contribution(ts, "cyber", w * _decay((now - ts).total_seconds()), al.rule_id,
                         al.user_id, al.camera_id, zone_of(al.camera_id, cameras))
        )

    for ev in db.scalars(select(SecurityEvent).where(SecurityEvent.timestamp >= since)):
        base = _EVENT_WEIGHT.get(ev.event_type)
        if base is None:
            continue
        ts = norm_ts(ev.timestamp)
        out.append(
            Contribution(ts, "cyber", base * _decay((now - ts).total_seconds()), ev.event_type.lower(),
                         ev.user_id, ev.camera_id, zone_of(ev.camera_id, cameras, ev.event_metadata))
        )

    for pe in db.scalars(select(PhysicalEvent).where(PhysicalEvent.timestamp >= since)):
        ts = norm_ts(pe.timestamp)
        w = _PHYSICAL_WEIGHT.get(pe.severity, 5.0) * (0.5 + 0.5 * max(min(pe.score, 1.0), 0.0))
        out.append(
            Contribution(ts, "physical", w * _decay((now - ts).total_seconds()), pe.event_type,
                         None, pe.camera_id, pe.zone or zone_of(pe.camera_id, cameras))
        )
    return out


def _score(items: list[Contribution]) -> dict:
    total = sum(c.weight for c in items)
    cyber = [c for c in items if c.domain == "cyber"]
    phys = [c for c in items if c.domain == "physical"]
    window = timedelta(seconds=settings.correlation_window_seconds)
    correlated = any(abs(c.ts - p.ts) <= window for c in cyber for p in phys)
    if correlated:
        total *= settings.correlation_multiplier
    score = round(min(total, 100.0), 1)
    top = sorted(items, key=lambda c: c.weight, reverse=True)[:3]
    return {
        "score": score,
        "level": band(score),
        "correlated": correlated,
        "cyber_signals": len(cyber),
        "physical_signals": len(phys),
        "top_reasons": [c.label for c in top],
    }


def compute_risk_scores(db: Session, hours: int = 24, now: datetime | None = None) -> dict[str, list[dict]]:
    now = now or datetime.now(timezone.utc)
    contribs = collect_contributions(db, now, hours)
    registry = load_cameras(db)

    # Physical events carry no user. Attribute them to anyone who badged into that zone
    # within the correlation window, so a user can be cross-domain correlated.
    window = timedelta(seconds=settings.correlation_window_seconds)
    swipes = [
        (norm_ts(e.timestamp), e.user_id, zone_of(e.camera_id, registry, e.event_metadata))
        for e in db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.event_type == EventType.BADGE_SWIPE.value,
                SecurityEvent.timestamp >= now - timedelta(hours=hours),
            )
        )
        if e.user_id
    ]

    groups: dict[str, dict[str, list[Contribution]]] = {"user": {}, "camera": {}, "zone": {}}
    for c in contribs:
        users = {c.user} if c.user else set()
        if c.domain == "physical" and c.zone:
            users |= {u for ts, u, z in swipes if z == c.zone and abs(ts - c.ts) <= window}
        for u in users:
            groups["user"].setdefault(u, []).append(c)
        if c.camera:
            groups["camera"].setdefault(c.camera, []).append(c)
        if c.zone:
            groups["zone"].setdefault(c.zone, []).append(c)

    # Cameras and zones with no activity still appear, at zero.
    for cam in registry.values():
        groups["camera"].setdefault(cam.camera_id, [])
        groups["zone"].setdefault(cam.zone, [])

    result: dict[str, list[dict]] = {}
    for etype, members in groups.items():
        rows = [{"entity_type": etype, "entity_id": eid, **_score(items)} for eid, items in members.items()]
        rows.sort(key=lambda r: r["score"], reverse=True)
        result[etype] = rows
    return result
