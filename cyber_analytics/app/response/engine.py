"""Response actions (Phase 6): what the platform does about an alert.

    notify     post the alert to a webhook (Slack/Discord/Teams style) and/or Telegram
    block_ip   refuse the alert's source address at the VMS login (auth server checks
               GET /api/v1/response/blocked); expires after RESPONSE_BLOCK_MINUTES
    lock_user  lock the account in the VMS auth server and end its sessions
    bookmark   mark the footage window around the alert on the camera for preservation

Every action, automatic or manual, is written to response_actions. Automatic
notify and bookmark are on by default; automatic block and lock are opt-in
(RESPONSE_AUTO_BLOCK / RESPONSE_AUTO_LOCK) because they affect real users.
"""

from __future__ import annotations

import json
import logging
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import database
from app.config import settings
from app.correlation.common import norm_ts
from app.models import BlockedIP, CyberAlert, FootageBookmark, ResponseAction

logger = logging.getLogger("cyber_analytics.response")

ACTIONS = ("notify", "block_ip", "lock_user", "bookmark")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
BLOCK_RULES = {"RULE_BRUTE_FORCE", "RULE_CREDENTIAL_STUFFING", "RULE_NETWORK_THREAT", "RULE_MULTI_STAGE"}
LOCK_RULES = {"ML_ANOMALY", "RULE_IMPOSSIBLE_ACCESS", "RULE_MASS_EXPORT"}


class ActionUnavailable(ValueError):
    """The action does not apply to this alert (e.g. block_ip without a source IP)."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _log(db: Session, *, action: str, alert: CyberAlert | None, target: str | None, mode: str, status: str,
         detail: str, actor: str) -> ResponseAction:
    row = ResponseAction(created_at=_now(), alert_id=alert.id if alert else None, action=action, target=target,
                         mode=mode, status=status, detail=detail, actor=actor)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def available_actions(alert: CyberAlert) -> list[str]:
    acts = ["notify"]
    if alert.ip_address:
        acts.append("block_ip")
    if alert.user_id:
        acts.append("lock_user")
    if alert.camera_id:
        acts.append("bookmark")
    return acts


# --- notify -------------------------------------------------------------------------

def notification_channels() -> list[str]:
    out = []
    if settings.notify_webhook_url:
        out.append("webhook")
    if settings.telegram_bot_token and settings.telegram_chat_id:
        out.append("telegram")
    return out


def local_time(dt: datetime) -> str:
    """Format a timestamp in DISPLAY_TIMEZONE (IST by default), falling back to UTC."""
    try:
        from zoneinfo import ZoneInfo

        tz = ZoneInfo(settings.display_timezone)
    except Exception:
        return f"{norm_ts(dt):%d %b %Y %H:%M:%S} UTC"
    local = norm_ts(dt).astimezone(tz)
    return f"{local:%d %b %Y %H:%M:%S} {local.tzname() or settings.display_timezone}"


def format_message(alert: CyberAlert) -> str:
    where = " · ".join(p for p in (
        f"camera {alert.camera_id}" if alert.camera_id else None,
        f"user {alert.user_id}" if alert.user_id else None,
    ) if p)
    count = (alert.raw_evidence or {}).get("occurrences")
    times = f" (x{count})" if count and int(count) > 1 else ""
    return (f"[{alert.severity.upper()}] {alert.rule_id}{times}\n{alert.explanation}"
            + (f"\n{where}" if where else "") + f"\nAlert {alert.id} at {local_time(alert.created_at)}")


def _post_json(url: str, payload: dict[str, Any]) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as res:
        res.read()


def send_notification(text: str, alert_payload: dict[str, Any] | None = None) -> list[str]:
    """Send to every configured channel. Returns per-channel results; raises if all fail."""
    results, errors = [], []
    if settings.notify_webhook_url:
        try:
            _post_json(settings.notify_webhook_url, {"text": text, "content": text, "alert": alert_payload})
            results.append("webhook ok")
        except (OSError, ValueError) as exc:
            errors.append(f"webhook failed: {exc}")
    if settings.telegram_bot_token and settings.telegram_chat_id:
        url = f"https://api.telegram.org/bot{urllib.parse.quote(settings.telegram_bot_token, safe=':')}/sendMessage"
        try:
            _post_json(url, {"chat_id": settings.telegram_chat_id, "text": text})
            results.append("telegram ok")
        except (OSError, ValueError) as exc:
            errors.append(f"telegram failed: {type(exc).__name__}")  # the URL holds the token: keep it out
    if errors and not results:
        raise RuntimeError("; ".join(errors))
    return results + errors


def _notify(db: Session, alert: CyberAlert, mode: str, actor: str) -> ResponseAction:
    channels = notification_channels()
    if not channels:
        return _log(db, action="notify", alert=alert, target=None, mode=mode, status="skipped", actor=actor,
                    detail="No channel configured: set NOTIFY_WEBHOOK_URL or TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID.")
    text = format_message(alert)
    payload = {"id": str(alert.id), "rule_id": alert.rule_id, "severity": alert.severity,
               "camera_id": alert.camera_id, "user_id": alert.user_id, "explanation": alert.explanation}
    row = _log(db, action="notify", alert=alert, target=", ".join(channels), mode=mode, status="pending",
               actor=actor, detail="Sending...")

    def deliver(session: Session, row_id: Any) -> None:
        record = session.get(ResponseAction, row_id)
        try:
            outcome = send_notification(text, payload)
            record.status, record.detail = "done", "; ".join(outcome)
        except RuntimeError as exc:
            record.status, record.detail = "failed", str(exc)
        session.commit()

    if settings.response_async:
        def run() -> None:
            session = database.SessionLocal()
            try:
                deliver(session, row.id)
            except Exception:
                logger.exception("notification delivery failed")
            finally:
                session.close()
        threading.Thread(target=run, name="notify", daemon=True).start()
    else:
        deliver(db, row.id)
        db.refresh(row)
    return row


# --- block / unblock ----------------------------------------------------------------

def _block(db: Session, alert: CyberAlert, mode: str, actor: str) -> ResponseAction:
    if not alert.ip_address:
        raise ActionUnavailable("This alert has no source IP to block.")
    now = _now()
    existing = db.scalars(select(BlockedIP).where(BlockedIP.ip_hash == alert.ip_address, BlockedIP.active.is_(True))).first()
    masked = (alert.raw_evidence or {}).get("masked_ip") or _masked_ip_for(db, alert.ip_address)
    until = now + timedelta(minutes=settings.response_block_minutes)
    if existing is not None and (existing.expires_at is None or norm_ts(existing.expires_at) > now):
        existing.expires_at = None if existing.expires_at is None else max(norm_ts(existing.expires_at), until)
        db.commit()
        return _log(db, action="block_ip", alert=alert, target=masked or alert.ip_address[:12], mode=mode,
                    status="done", actor=actor, detail="Already blocked; block extended.")
    db.add(BlockedIP(ip_hash=alert.ip_address, masked_ip=masked, reason=f"{alert.rule_id}: {alert.explanation}"[:500],
                     alert_id=alert.id, created_at=now, expires_at=until, active=True))
    db.commit()
    return _log(db, action="block_ip", alert=alert, target=masked or alert.ip_address[:12], mode=mode, status="done",
                actor=actor, detail=f"Logins from this address refused until {until:%H:%M} UTC "
                f"({settings.response_block_minutes} min).")


def _masked_ip_for(db: Session, ip_hash: str) -> str | None:
    from app.models import SecurityEvent

    meta = db.scalars(select(SecurityEvent.event_metadata).where(SecurityEvent.ip_address == ip_hash)
                      .order_by(SecurityEvent.timestamp.desc()).limit(1)).first()
    return (meta or {}).get("masked_ip")


def unblock(db: Session, block_id: Any, actor: str) -> ResponseAction:
    row = db.get(BlockedIP, block_id)
    if row is None:
        raise KeyError(block_id)
    row.active = False
    db.commit()
    return _log(db, action="unblock_ip", alert=None, target=row.masked_ip or row.ip_hash[:12], mode="manual",
                status="done", actor=actor, detail="Block lifted by an operator.")


def is_blocked(db: Session, ip_hash: str) -> BlockedIP | None:
    now = _now()
    for row in db.scalars(select(BlockedIP).where(BlockedIP.ip_hash == ip_hash, BlockedIP.active.is_(True))):
        if row.expires_at is None or norm_ts(row.expires_at) > now:
            return row
        row.active = False  # expired
        db.commit()
    return None


# --- lock user ----------------------------------------------------------------------

def _lock(db: Session, alert: CyberAlert, mode: str, actor: str) -> ResponseAction:
    if not alert.user_id:
        raise ActionUnavailable("This alert is not about a user account.")
    body = json.dumps({"username": alert.user_id, "minutes": settings.response_lock_minutes,
                       "reason": f"{alert.rule_id} alert {alert.id}"}).encode()
    req = urllib.request.Request(f"{settings.vms_auth_url.rstrip('/')}/admin/lock", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-Ingest-Key": settings.cyber_ingest_api_key})
    try:
        with urllib.request.urlopen(req, timeout=4) as res:
            res.read()
        status, detail = "done", f"Account locked for {settings.response_lock_minutes} min and signed out."
    except urllib.error.HTTPError as exc:
        status = "failed"
        detail = "No such account in the VMS (it may be a guessed username)." if exc.code == 404 else f"Auth server answered HTTP {exc.code}."
    except OSError as exc:
        status, detail = "failed", f"Auth server unreachable at {settings.vms_auth_url} ({exc})."
    return _log(db, action="lock_user", alert=alert, target=alert.user_id, mode=mode, status=status,
                actor=actor, detail=detail)


# --- bookmark -----------------------------------------------------------------------

def _bookmark(db: Session, alert: CyberAlert, mode: str, actor: str) -> ResponseAction:
    if not alert.camera_id:
        raise ActionUnavailable("This alert is not tied to a camera.")
    t = norm_ts(alert.created_at)
    start, end = t - timedelta(seconds=settings.bookmark_seconds_before), t + timedelta(seconds=settings.bookmark_seconds_after)
    db.add(FootageBookmark(created_at=_now(), camera_id=alert.camera_id, start_at=start, end_at=end,
                           reason=f"{alert.rule_id}: {alert.explanation}"[:500], alert_id=alert.id))
    db.commit()
    return _log(db, action="bookmark", alert=alert, target=alert.camera_id, mode=mode, status="done", actor=actor,
                detail=f"Footage {start:%H:%M:%S}-{end:%H:%M:%S} UTC marked for preservation.")


_HANDLERS = {"notify": _notify, "block_ip": _block, "lock_user": _lock, "bookmark": _bookmark}


def execute(db: Session, alert: CyberAlert, action: str, *, mode: str = "manual", actor: str = "operator") -> ResponseAction:
    if action not in _HANDLERS:
        raise ActionUnavailable(f"Unknown action '{action}'.")
    return _HANDLERS[action](db, alert, mode, actor)


def auto_respond(db: Session, alert: CyberAlert) -> list[ResponseAction]:
    """Policy for a newly created alert."""
    if not settings.response_auto_enabled:
        return []
    done: list[ResponseAction] = []
    rank = SEVERITY_RANK.get(alert.severity, 0)
    if rank >= SEVERITY_RANK.get(settings.response_auto_notify_min_severity, 2):
        done.append(_notify(db, alert, "auto", "system"))
    if settings.response_auto_bookmark and alert.camera_id:
        done.append(_bookmark(db, alert, "auto", "system"))
    if settings.response_auto_block and alert.rule_id in BLOCK_RULES and alert.ip_address:
        done.append(_block(db, alert, "auto", "system"))
    if settings.response_auto_lock and alert.rule_id in LOCK_RULES and alert.user_id:
        done.append(_lock(db, alert, "auto", "system"))
    return done
