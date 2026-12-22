"""Camera health state machine and the scheduled stale-camera scanner.

The camera monitor (collectors/camera_monitor.py) watches each stream and reports
its state. This module turns state *changes* into security events, so a camera that
stays offline produces one CAMERA_OFFLINE event rather than one per report:

    -> online    CAMERA_HEARTBEAT (stream up / recovered)
    -> offline   CAMERA_OFFLINE   (raises a critical RULE_CAMERA_TAMPERING alert)
    -> tampered  CAMERA_TAMPER    (alert + a physical event for cyber-physical correlation)
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import database
from app.config import settings
from app.correlation.common import load_cameras, norm_ts
from app.events import log_security_event
from app.models import CameraStream, EventType, PhysicalEvent

logger = logging.getLogger("cyber_analytics.cameras")

MONITOR_IP = "camera-monitor"
STATUSES = ("online", "offline", "tampered")


def mask_stream_url(url: str | None) -> str | None:
    """Hide the password in rtsp://user:pass@host/... before showing a URL."""
    if not url:
        return None
    parts = urlsplit(url)
    if parts.password is None:
        return url
    netloc = f"{parts.username}:***@{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def stream_security(url: str | None) -> dict[str, Any]:
    """What the URL alone says about the stream's transport security."""
    if not url:
        return {"scheme": None, "encrypted": False, "credentials": False}
    parts = urlsplit(url)
    scheme = parts.scheme.lower() if parts.scheme else ("device" if url.strip().isdigit() else "file")
    return {
        "scheme": scheme,
        "encrypted": scheme in ("rtsps", "https", "srtp"),
        "credentials": parts.password is not None or parts.username is not None,
    }


def apply_status(
    db: Session,
    stream: CameraStream,
    status: str,
    *,
    reason: str | None = None,
    tamper_type: str | None = None,
    score: float | None = None,
    width: int | None = None,
    height: int | None = None,
    fps: float | None = None,
    now: datetime | None = None,
    source: str = "camera_monitor",
) -> bool:
    """Record a report about one camera. Returns True when the status changed."""
    if status not in STATUSES:
        raise ValueError(f"unknown camera status {status!r}")
    now = now or datetime.now(timezone.utc)
    previous = stream.status
    stream.last_report_at = now
    if status in ("online", "tampered"):  # the stream is delivering frames
        stream.last_seen_at = now
        stream.width, stream.height, stream.fps = width or stream.width, height or stream.height, fps or stream.fps

    changed = status != previous
    if changed:
        stream.status = status
        stream.status_since = now
    if changed or reason:
        stream.status_reason = reason
    db.commit()
    if not changed:
        return False

    cam_id = stream.camera_id
    meta: dict[str, Any] = {"previous_status": previous, "source": source}
    if reason:
        meta["reason"] = reason
    logger.info("camera %s: %s -> %s (%s)", cam_id, previous, status, reason or "-")

    if status == "online":
        meta["status"] = "online"
        if width and height:
            meta["resolution"] = f"{width}x{height}"
        log_security_event(db, event_type=EventType.CAMERA_HEARTBEAT, ip_address=MONITOR_IP,
                           camera_id=cam_id, success=True, metadata=meta, timestamp=now)
    elif status == "offline":
        log_security_event(db, event_type=EventType.CAMERA_OFFLINE, ip_address=MONITOR_IP,
                           camera_id=cam_id, success=False, metadata=meta, timestamp=now)
    else:  # tampered
        meta.update({"tamper_type": tamper_type or "unknown", "score": score})
        log_security_event(db, event_type=EventType.CAMERA_TAMPER, ip_address=MONITOR_IP,
                           camera_id=cam_id, success=False, metadata=meta, timestamp=now)
        cam = load_cameras(db).get(cam_id)
        db.add(PhysicalEvent(
            timestamp=now, camera_id=cam_id, zone=cam.zone if cam else None,
            event_type="camera_tamper", severity="critical",
            score=max(0.0, min(float(score if score is not None else 0.9), 1.0)),
            description=f"{(tamper_type or 'video tampering').replace('_', ' ')}: {reason or 'detected by camera monitor'}",
            source=source,
        ))
        db.commit()
        from app.correlation.playbooks import run_playbooks_safely

        run_playbooks_safely(db)
    return True


def scan_stale_cameras(db: Session, now: datetime | None = None) -> list[str]:
    """Mark monitored cameras offline when no report arrived within the timeout.

    Covers what the monitor cannot report itself: the monitor crashing, its host
    losing the network, or someone killing it. Returns the camera ids marked offline.
    """
    now = now or datetime.now(timezone.utc)
    timeout = timedelta(seconds=settings.camera_offline_timeout_seconds)
    marked: list[str] = []
    for stream in db.scalars(select(CameraStream).where(CameraStream.enabled.is_(True))):
        if not stream.stream_url or stream.status in ("offline", "unknown") or stream.last_report_at is None:
            continue
        silent = now - norm_ts(stream.last_report_at)
        if silent > timeout:
            apply_status(
                db, stream, "offline", now=now, source="heartbeat_scanner",
                reason=f"No report from the camera monitor for {int(silent.total_seconds())}s "
                f"(timeout {settings.camera_offline_timeout_seconds}s)",
            )
            marked.append(stream.camera_id)
    return marked


class StaleCameraScanner:
    """Background thread running scan_stale_cameras on an interval."""

    def __init__(self, interval_seconds: int) -> None:
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="stale-camera-scanner", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            db = database.SessionLocal()
            try:
                scan_stale_cameras(db)
            except Exception:  # keep scanning even if one pass fails
                logger.exception("stale camera scan failed")
            finally:
                db.close()
