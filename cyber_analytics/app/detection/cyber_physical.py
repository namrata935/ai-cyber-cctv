"""Cyber-physical correlation: an attack on a camera plus a physical incident on it.

Attackers blind or hijack a camera before (or right after) acting in front of it.
When a camera has a cyber alert (tampering, offline, config change, IDS threat,
ARP spoofing, brute force on the camera, multi-stage) AND the AI video engine
reports violence, a weapon, an intrusion or theft on the same camera within
CYBER_PHYSICAL_WINDOW_SECONDS, in either order, one critical
RULE_CYBER_PHYSICAL alert links the two.

Checked from both sides: when a physical event arrives (routers/correlation.py)
and when a new cyber alert on a camera is stored (alert_pipeline.process_alerts).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import norm_ts
from app.detection.rules import Alert, Severity

RULE = "RULE_CYBER_PHYSICAL"
PHYSICAL_THREATS = ("violence", "fight", "weapon", "intrusion", "theft", "assault", "forced")
# Alerts that are themselves correlations or physical; they never count as the cyber half.
NOT_CYBER = {RULE, "RULE_PHYSICAL_THREAT"}


def is_physical_threat(event_type: str | None) -> bool:
    t = (event_type or "").lower()
    return t != "camera_tamper" and any(k in t for k in PHYSICAL_THREATS)


def _pretty(rule_id: str) -> str:
    return rule_id.removeprefix("RULE_").removeprefix("PB_").replace("_", " ").lower()


def _build(camera_id: str, cyber: list[Any], physical: list[Any]) -> Alert:
    rules = sorted({a.rule_id for a in cyber})
    kinds = sorted({p.event_type for p in physical})
    first_cyber = min(norm_ts(a.created_at) for a in cyber)
    first_phys = min(norm_ts(p.timestamp) for p in physical)
    order = "before" if first_cyber <= first_phys else "after"
    return Alert(
        rule_id=RULE,
        severity=Severity.CRITICAL,
        entity_type="camera",
        entity_id=camera_id,
        evidence={
            "camera_id": camera_id,
            "cyber_rules": rules,
            "cyber_alert_ids": [str(a.id) for a in cyber[:10]],
            "physical_events": [{"type": p.event_type, "severity": p.severity, "time": norm_ts(p.timestamp).isoformat(),
                                 "description": (p.description or "")[:200], "incident_ref": p.incident_ref}
                                for p in physical[:5]],
            "cyber_first": order == "before",
            "window_seconds": settings.cyber_physical_window_seconds,
        },
        reason=(f"Coordinated cyber-physical attack on {camera_id}: {', '.join(_pretty(r) for r in rules)} "
                f"{order} {', '.join(k.removesuffix('_detected').replace('_', ' ') for k in kinds)} "
                f"detected by the AI video engine "
                f"within {settings.cyber_physical_window_seconds // 60} min."),
        confidence=0.95,
    )


def _window() -> timedelta:
    return timedelta(seconds=settings.cyber_physical_window_seconds)


def _cyber_alerts(db: Session, camera_id: str, around: datetime) -> list[Any]:
    from app.models import CyberAlert

    w = _window()
    return [a for a in db.scalars(
        select(CyberAlert).where(CyberAlert.camera_id == camera_id, CyberAlert.created_at >= around - w,
                                 CyberAlert.created_at <= around + w)
        .order_by(CyberAlert.created_at.desc()).limit(50)
    ) if a.rule_id not in NOT_CYBER]


def _physical_events(db: Session, camera_id: str, around: datetime) -> list[Any]:
    from app.models import PhysicalEvent

    w = _window()
    return [p for p in db.scalars(
        select(PhysicalEvent).where(PhysicalEvent.camera_id == camera_id, PhysicalEvent.timestamp >= around - w,
                                    PhysicalEvent.timestamp <= around + w)
        .order_by(PhysicalEvent.timestamp.desc()).limit(50)
    ) if is_physical_threat(p.event_type)]


def check_physical_event(db: Session, event: Any) -> Alert | None:
    """A physical incident arrived: was its camera under cyber attack around then?"""
    if not event.camera_id or not is_physical_threat(event.event_type):
        return None
    cyber = _cyber_alerts(db, event.camera_id, norm_ts(event.timestamp))
    return _build(event.camera_id, cyber, [event]) if cyber else None


def check_cyber_alert(db: Session, row: Any) -> Alert | None:
    """A new cyber alert on a camera: was there a physical incident on it around then?"""
    if not row.camera_id or row.rule_id in NOT_CYBER:
        return None
    physical = _physical_events(db, row.camera_id, norm_ts(row.created_at or datetime.now(timezone.utc)))
    return _build(row.camera_id, [row], physical) if physical else None
