"""Cyber-physical correlation API: timeline, risk scores, playbooks, insider threats."""

from __future__ import annotations

import logging

from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.correlation.common import load_cameras, load_profiles, norm_ts
from app.correlation.insider import compute_insider_report
from app.correlation.playbooks import PLAYBOOKS, evaluate_playbooks, run_playbooks_safely
from app.correlation.risk import compute_risk_scores
from app.correlation.timeline import build_stories, collect_entries
from app.database import get_db
from app.deps import require_admin
from app.models import PhysicalEvent

logger = logging.getLogger("cyber_analytics.correlation")

router = APIRouter(prefix="/api/v1", tags=["correlation"], dependencies=[Depends(require_admin)])


class PhysicalEventIn(BaseModel):
    """Posted by the AI engine when it detects something on a camera."""

    camera_id: str
    event_type: str = Field(description="violence, intrusion, motion, loitering, tamper, ...")
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    score: float = Field(default=0.5, ge=0.0, le=1.0)
    zone: str | None = None
    description: str | None = None
    incident_ref: str | None = None
    timestamp: datetime | None = None


@router.post("/physical-events", status_code=201)
def ingest_physical_event(body: PhysicalEventIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    cam = load_cameras(db).get(body.camera_id)
    zone = body.zone or (cam.zone if cam else None)
    row = PhysicalEvent(
        timestamp=body.timestamp or datetime.now(timezone.utc), camera_id=body.camera_id, zone=zone,
        event_type=body.event_type.lower(), severity=body.severity, score=body.score,
        description=body.description, incident_ref=body.incident_ref,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    run_playbooks_safely(db)
    correlated = _correlate_cyber_physical(db, row)
    return {"id": str(row.id), "camera_id": row.camera_id, "zone": row.zone, "cyber_physical_alert": correlated}


def _correlate_cyber_physical(db: Session, row: PhysicalEvent) -> str | None:
    """Link an AI incident with cyber alerts on the same camera (app/detection/cyber_physical.py)."""
    from app.detection.alert_pipeline import record_alert
    from app.detection.cyber_physical import check_physical_event
    from app.events import run_auto_response

    try:
        alert = check_physical_event(db, row)
        if alert is None:
            return None
        alert_row, is_new = record_alert(db, alert)
        if is_new:
            run_auto_response(db, alert_row)
        return str(alert_row.id)
    except Exception:  # correlation must never make the AI engine's report fail
        logger.exception("cyber-physical correlation failed")
        return None


@router.get("/physical-events")
def list_physical_events(
    db: Session = Depends(get_db),
    hours: int = Query(default=24, ge=1, le=720),
    camera_id: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(PhysicalEvent).where(
        PhysicalEvent.timestamp >= datetime.now(timezone.utc) - timedelta(hours=hours)
    ).order_by(PhysicalEvent.timestamp.desc()).limit(500)
    if camera_id:
        stmt = stmt.where(PhysicalEvent.camera_id == camera_id)
    return [
        {"id": str(r.id), "timestamp": norm_ts(r.timestamp).isoformat(), "camera_id": r.camera_id, "zone": r.zone,
         "event_type": r.event_type, "severity": r.severity, "score": r.score, "description": r.description}
        for r in db.scalars(stmt)
    ]


@router.get("/topology")
def topology(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {
        "cameras": [{"camera_id": c.camera_id, "name": c.name, "zone": c.zone, "vlan": c.vlan, "restricted": c.restricted}
                    for c in load_cameras(db).values()],
        "access_profiles": [{"user_id": p.user_id, "role": p.role, "authorized_zones": p.authorized_zones,
                             "shift_start_hour": p.shift_start_hour, "shift_end_hour": p.shift_end_hour}
                            for p in load_profiles(db).values()],
    }


@router.get("/correlation/timeline")
def timeline(
    db: Session = Depends(get_db),
    hours: int = Query(default=24, ge=1, le=720),
    gap_seconds: int | None = Query(default=None, ge=30, le=7200),
    camera_id: str | None = None,
    user_id: str | None = None,
    zone: str | None = None,
    cross_domain_only: bool = False,
) -> dict[str, Any]:
    """Time-ordered stories that join cyber, badge and AI events sharing a camera, zone or user."""
    entries = collect_entries(db, datetime.now(timezone.utc) - timedelta(hours=hours))
    stories = build_stories(entries, gap_seconds)
    stories = [
        s for s in stories
        if (not camera_id or camera_id in s.cameras) and (not user_id or user_id in s.users)
        and (not zone or zone in s.zones) and (s.cross_domain or not cross_domain_only)
    ]
    return {"hours": hours, "story_count": len(stories),
            "cross_domain_count": sum(s.cross_domain for s in stories),
            "stories": [s.to_dict() for s in stories]}


@router.get("/risk/scores")
def risk_scores(db: Session = Depends(get_db), hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
    return {"hours": hours, **compute_risk_scores(db, hours)}


@router.get("/playbooks")
def list_playbooks(db: Session = Depends(get_db), window_seconds: int | None = Query(default=None, ge=60, le=86400)) -> dict[str, Any]:
    """Playbook definitions plus any that currently match (not persisted)."""
    return {
        "playbooks": [{"id": p.id, "name": p.name, "severity": p.severity, "description": p.description,
                       "conditions": list(p.conditions)} for p in PLAYBOOKS.values()],
        "hits": evaluate_playbooks(db, window_seconds=window_seconds),
    }


@router.post("/playbooks/evaluate")
def run_playbooks(db: Session = Depends(get_db), window_seconds: int | None = Query(default=None, ge=60, le=86400)) -> dict[str, Any]:
    """Evaluate now and raise a cyber alert (de-duplicated) for every hit."""
    hits = evaluate_playbooks(db, window_seconds=window_seconds, persist=True)
    return {"hits": hits, "alerts_created": sum(1 for h in hits if h.get("alert_created"))}


@router.get("/insider/users")
def insider_users(db: Session = Depends(get_db), days: int = Query(default=7, ge=1, le=90)) -> dict[str, Any]:
    return {"days": days, "users": compute_insider_report(db, days)}
