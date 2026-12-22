"""Camera registry and live health.

Admin endpoints (X-Admin-Key) let operators register cameras and read their health.
Collector endpoints (X-Ingest-Key, required even in demo mode) are used by the camera
monitor to fetch stream URLs and report what it sees.
"""

from __future__ import annotations

import hmac
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.camera_health import apply_status, mask_stream_url, stream_security
from app.network_inventory import stream_host
from app.config import settings
from app.correlation.common import norm_ts
from app.database import get_db
from app.deps import require_admin
from app.models import CameraRegistry, CameraStream, CyberAlert, EventType, SecurityEvent

router = APIRouter(prefix="/api/v1", tags=["cameras"])

_ID_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


def require_collector_key(x_ingest_key: str | None = Header(default=None, alias="X-Ingest-Key")) -> None:
    """Stream URLs can hold camera passwords, so collectors always need the key."""
    if x_ingest_key is None or not hmac.compare_digest(x_ingest_key, settings.cyber_ingest_api_key):
        raise HTTPException(status_code=401, detail="Ingest key required")


class CameraIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    zone: str = Field(default="Unassigned", min_length=1, max_length=64)
    vlan: str = Field(default="unknown", max_length=32)
    restricted: bool = False
    stream_url: str | None = Field(
        default=None, max_length=2048,
        description="rtsp://user:pass@host:554/path, http://phone:8080/video, a webcam index such as 0, or a video file path",
    )
    enabled: bool = True


class StatusReport(BaseModel):
    status: Literal["online", "offline", "tampered"]
    reason: str | None = Field(default=None, max_length=500)
    tamper_type: str | None = Field(default=None, max_length=64)
    score: float | None = Field(default=None, ge=0, le=1)
    width: int | None = Field(default=None, ge=1, le=20000)
    height: int | None = Field(default=None, ge=1, le=20000)
    fps: float | None = Field(default=None, ge=0, le=1000)


def _camera_view(cam: CameraRegistry, stream: CameraStream | None, open_alerts: int,
                 unauthorized: int, now: datetime) -> dict[str, Any]:
    url = stream.stream_url if stream else None
    sec = stream_security(url)
    monitored = bool(stream and stream.enabled and url)
    last_seen = norm_ts(stream.last_seen_at) if stream and stream.last_seen_at else None
    return {
        "camera_id": cam.camera_id,
        "name": cam.name,
        "zone": cam.zone,
        "vlan": cam.vlan,
        "restricted": cam.restricted,
        "monitored": monitored,
        "enabled": bool(stream.enabled) if stream else False,
        "stream_url_masked": mask_stream_url(url),
        "stream_scheme": sec["scheme"],
        "stream_encrypted": sec["encrypted"],
        "stream_credentials": sec["credentials"],
        "status": (stream.status if stream else "unknown") if monitored else "unmonitored",
        "status_reason": stream.status_reason if stream else None,
        "status_since": stream.status_since.isoformat() if stream and stream.status_since else None,
        "last_seen_at": last_seen.isoformat() if last_seen else None,
        "seconds_since_seen": int((now - last_seen).total_seconds()) if last_seen else None,
        "resolution": f"{stream.width}x{stream.height}" if stream and stream.width and stream.height else None,
        "fps": stream.fps if stream else None,
        "open_alerts": open_alerts,
        "unauthorized_attempts_24h": unauthorized,
    }


@router.get("/cameras", dependencies=[Depends(require_admin)])
def list_cameras(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    streams = {s.camera_id: s for s in db.scalars(select(CameraStream))}
    open_alerts = dict(db.execute(
        select(CyberAlert.camera_id, func.count()).where(
            CyberAlert.camera_id.is_not(None), CyberAlert.status != "resolved"
        ).group_by(CyberAlert.camera_id)
    ).all())
    unauthorized = dict(db.execute(
        select(SecurityEvent.camera_id, func.count()).where(
            SecurityEvent.camera_id.is_not(None),
            SecurityEvent.event_type.in_([EventType.LOGIN_FAILED.value, EventType.PERMISSION_DENIED.value]),
            SecurityEvent.timestamp >= now - timedelta(hours=24),
        ).group_by(SecurityEvent.camera_id)
    ).all())
    cams = db.scalars(select(CameraRegistry).order_by(CameraRegistry.camera_id))
    return [
        _camera_view(c, streams.get(c.camera_id), open_alerts.get(c.camera_id, 0),
                     unauthorized.get(c.camera_id, 0), now)
        for c in cams
    ]


@router.put("/cameras/{camera_id}", dependencies=[Depends(require_admin)])
def upsert_camera(camera_id: str, body: CameraIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    if not re.match(_ID_PATTERN, camera_id):
        raise HTTPException(status_code=422, detail="camera_id may use letters, digits, '.', '_' and '-' (max 64)")
    cam = db.get(CameraRegistry, camera_id)
    if cam is None:
        cam = CameraRegistry(camera_id=camera_id, name=body.name, zone=body.zone, vlan=body.vlan,
                             restricted=body.restricted)
        db.add(cam)
    else:
        cam.name, cam.zone, cam.vlan, cam.restricted = body.name, body.zone, body.vlan, body.restricted
    stream = db.get(CameraStream, camera_id)
    url = (body.stream_url or "").strip() or None
    if stream is None:
        stream = CameraStream(camera_id=camera_id, status="unknown", enabled=body.enabled, stream_url=url)
        db.add(stream)
    else:
        if url != stream.stream_url:  # new source: forget the old stream's state
            stream.status, stream.status_reason, stream.status_since = "unknown", None, None
            stream.last_seen_at = stream.last_report_at = None
            stream.width = stream.height = None
            stream.fps = None
        stream.stream_url, stream.enabled = url, body.enabled
    db.commit()
    return _camera_view(cam, stream, 0, 0, datetime.now(timezone.utc))


@router.delete("/cameras/{camera_id}", dependencies=[Depends(require_admin)])
def delete_camera(camera_id: str, db: Session = Depends(get_db)) -> dict[str, str]:
    cam, stream = db.get(CameraRegistry, camera_id), db.get(CameraStream, camera_id)
    if cam is None and stream is None:
        raise HTTPException(status_code=404, detail="Camera not found")
    for row in (cam, stream):
        if row is not None:
            db.delete(row)
    db.commit()
    return {"status": "deleted", "camera_id": camera_id}


@router.get("/collector/cameras", dependencies=[Depends(require_collector_key)])
def collector_cameras(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Cameras the monitor should watch, with their real (unmasked) stream URLs."""
    rows = db.scalars(select(CameraStream).where(CameraStream.enabled.is_(True), CameraStream.stream_url.is_not(None)))
    return [{"camera_id": s.camera_id, "stream_url": s.stream_url, "host": stream_host(s.stream_url)} for s in rows]


@router.post("/cameras/{camera_id}/status", dependencies=[Depends(require_collector_key)])
def report_status(camera_id: str, body: StatusReport, db: Session = Depends(get_db)) -> dict[str, Any]:
    stream = db.get(CameraStream, camera_id)
    if stream is None:
        raise HTTPException(status_code=404, detail="Camera not registered")
    changed = apply_status(
        db, stream, body.status, reason=body.reason, tamper_type=body.tamper_type, score=body.score,
        width=body.width, height=body.height, fps=body.fps,
    )
    return {"camera_id": camera_id, "status": stream.status, "changed": changed}
