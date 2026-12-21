from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.deps import require_admin, require_ingest_key
from app.events import log_security_event
from app.middleware import client_ip
from app.models import SecurityEvent
from app.schemas import SecurityEventIn, SecurityEventOut
from fastapi import Request

router = APIRouter(prefix="/api/v1", tags=["security-events"])


@router.post("/security-events", response_model=SecurityEventOut)
def ingest_event(
    payload: SecurityEventIn,
    request: Request,
    db: Session = Depends(get_db),
    trusted_collector: bool = Depends(require_ingest_key),
):
    """Accept a security event from another VMS service (auth server, camera poller...).

    Requires X-Ingest-Key outside demo mode. Only a keyed collector may state the
    end user's IP in the body; otherwise the caller's own IP is recorded.
    """
    reported_ip = payload.ip_address if (trusted_collector or settings.demo_mode) else None
    row = log_security_event(
        db,
        event_type=payload.event_type,
        ip_address=reported_ip or client_ip(request),
        user_agent=payload.user_agent or request.headers.get("user-agent"),
        user_id=payload.user_id,
        username_attempted=payload.username_attempted,
        camera_id=payload.camera_id,
        video_id=payload.video_id,
        success=payload.success,
        metadata=payload.metadata,
    )
    return SecurityEventOut.from_row(row)


@router.get("/security-events", response_model=list[SecurityEventOut], dependencies=[Depends(require_admin)])
def list_events(
    db: Session = Depends(get_db),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, le=500),
):
    stmt = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(limit)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    return [SecurityEventOut.from_row(row) for row in db.scalars(stmt)]
