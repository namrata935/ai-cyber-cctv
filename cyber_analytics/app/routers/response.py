"""Response actions API: run actions on alerts, audit log, blocklist, bookmarks."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import norm_ts
from app.database import get_db
from app.deps import require_admin
from app.models import BlockedIP, CyberAlert, FootageBookmark, ResponseAction
from app.privacy import hmac_hex
from app.response import engine
from app.routers.cameras import require_collector_key

router = APIRouter(prefix="/api/v1/response", tags=["response"])


class TestNotification(BaseModel):
    text: str = Field(default="Test notification from Secure VMS cyber analytics.", max_length=500)


def _iso(dt: Any) -> str | None:
    return norm_ts(dt).isoformat() if dt else None


def _action_view(r: ResponseAction) -> dict[str, Any]:
    return {"id": str(r.id), "created_at": _iso(r.created_at), "alert_id": str(r.alert_id) if r.alert_id else None,
            "action": r.action, "target": r.target, "mode": r.mode, "status": r.status, "detail": r.detail,
            "actor": r.actor}


def _block_view(b: BlockedIP) -> dict[str, Any]:
    return {"id": str(b.id), "masked_ip": b.masked_ip, "reason": b.reason, "created_at": _iso(b.created_at),
            "expires_at": _iso(b.expires_at), "alert_id": str(b.alert_id) if b.alert_id else None}


@router.get("/config", dependencies=[Depends(require_admin)])
def response_config() -> dict[str, Any]:
    """What runs automatically and which channels are set up (no secrets)."""
    return {
        "auto_enabled": settings.response_auto_enabled,
        "auto_notify_min_severity": settings.response_auto_notify_min_severity,
        "auto_bookmark": settings.response_auto_bookmark,
        "auto_block": settings.response_auto_block,
        "auto_lock": settings.response_auto_lock,
        "block_minutes": settings.response_block_minutes,
        "lock_minutes": settings.response_lock_minutes,
        "notification_channels": engine.notification_channels(),
    }


@router.get("/actions", dependencies=[Depends(require_admin)])
def list_actions(db: Session = Depends(get_db), limit: int = Query(default=50, ge=1, le=500),
                 alert_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    stmt = select(ResponseAction).order_by(ResponseAction.created_at.desc()).limit(limit)
    if alert_id:
        stmt = stmt.where(ResponseAction.alert_id == alert_id)
    return [_action_view(r) for r in db.scalars(stmt)]


@router.get("/alerts/{alert_id}/actions", dependencies=[Depends(require_admin)])
def alert_actions(alert_id: uuid.UUID, db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = db.get(CyberAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"available": engine.available_actions(alert),
            "history": list_actions(db=db, limit=50, alert_id=alert_id)}


@router.post("/alerts/{alert_id}/{action}", dependencies=[Depends(require_admin)])
def run_action(alert_id: uuid.UUID, action: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = db.get(CyberAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        row = engine.execute(db, alert, action, mode="manual", actor="operator")
    except engine.ActionUnavailable as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _action_view(row)


@router.post("/test-notification", dependencies=[Depends(require_admin)])
def test_notification(body: TestNotification) -> dict[str, Any]:
    if not engine.notification_channels():
        raise HTTPException(status_code=422, detail="No notification channel configured.")
    try:
        return {"results": engine.send_notification(body.text)}
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/blocklist", dependencies=[Depends(require_admin)])
def blocklist(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(BlockedIP).where(BlockedIP.active.is_(True)).order_by(BlockedIP.created_at.desc()))
    return [_block_view(b) for b in rows if engine.is_blocked(db, b.ip_hash) is not None]


@router.delete("/blocklist/{block_id}", dependencies=[Depends(require_admin)])
def remove_block(block_id: uuid.UUID, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return _action_view(engine.unblock(db, block_id, actor="operator"))
    except KeyError:
        raise HTTPException(status_code=404, detail="Block not found") from None


@router.get("/blocked", dependencies=[Depends(require_collector_key)])
def check_blocked(ip: str = Query(max_length=64), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Asked by the VMS auth server before each login (with the ingest key)."""
    row = engine.is_blocked(db, hmac_hex(ip.strip(), settings.cyber_hmac_secret))
    return {"blocked": row is not None, "until": _iso(row.expires_at) if row else None,
            "reason": row.reason if row else None}


@router.get("/bookmarks", dependencies=[Depends(require_admin)])
def bookmarks(db: Session = Depends(get_db), camera_id: str | None = None,
              limit: int = Query(default=50, ge=1, le=500)) -> list[dict[str, Any]]:
    stmt = select(FootageBookmark).order_by(FootageBookmark.created_at.desc()).limit(limit)
    if camera_id:
        stmt = stmt.where(FootageBookmark.camera_id == camera_id)
    return [{"id": str(b.id), "camera_id": b.camera_id, "start_at": _iso(b.start_at), "end_at": _iso(b.end_at),
             "reason": b.reason, "alert_id": str(b.alert_id) if b.alert_id else None,
             "created_at": _iso(b.created_at)} for b in db.scalars(stmt)]
