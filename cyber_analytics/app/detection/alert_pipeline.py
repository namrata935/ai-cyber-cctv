"""What happens to an alert after a rule fires (Phase 5):

1. Grouping: if the same rule already has an open alert for the same entity that
   was last seen within ALERT_DEDUP_WINDOW_SECONDS, that alert is updated (count,
   last seen, highest severity, latest explanation) instead of adding a new row.
   A brute-force attack of 200 attempts is one alert saying "x200", not 195 rows.
2. Escalation: when one IP, user or camera has open alerts from several different
   rules within ESCALATION_WINDOW_SECONDS, a critical RULE_MULTI_STAGE alert is
   raised: a scan, then brute force, then a tampered camera is one attack.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.correlation.common import norm_ts
from app.detection.rules import Alert, Severity

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MULTI_STAGE = "RULE_MULTI_STAGE"


def _sev(value: Severity | str) -> str:
    return value.value if isinstance(value, Severity) else str(value)


def _last_seen(row: Any) -> datetime:
    ev = row.raw_evidence or {}
    try:
        return norm_ts(datetime.fromisoformat(ev["last_seen"]))
    except (KeyError, TypeError, ValueError):
        return norm_ts(row.created_at)


def record_alert(db: Session, alert: Alert) -> tuple[Any, bool]:
    """Store an alert, grouping it into a matching open alert. Returns (row, is_new)."""
    from app.events import persist_alert
    from app.models import CyberAlert

    window = timedelta(seconds=settings.alert_dedup_window_seconds)
    ts = norm_ts(alert.created_at)
    existing = db.scalars(
        select(CyberAlert).where(
            CyberAlert.rule_id == alert.rule_id,
            CyberAlert.entity_type == alert.entity_type,
            CyberAlert.entity_id == alert.entity_id,
            CyberAlert.status != "resolved",
        ).order_by(CyberAlert.created_at.desc()).limit(1)
    ).first()

    if window.total_seconds() > 0 and existing is not None and ts - _last_seen(existing) <= window:
        evidence = dict(existing.raw_evidence or {})
        evidence["occurrences"] = int(evidence.get("occurrences", 1)) + 1
        evidence["last_seen"] = ts.isoformat()
        evidence["latest"] = alert.evidence
        existing.raw_evidence = evidence  # reassign so the JSON column is saved
        new_sev = _sev(alert.severity)
        if SEVERITY_RANK.get(new_sev, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = new_sev
        existing.explanation = alert.reason
        existing.confidence = max(existing.confidence, float(alert.confidence))
        db.commit()
        return existing, False

    alert.evidence = {**alert.evidence, "occurrences": 1, "last_seen": ts.isoformat()}
    return persist_alert(db, alert), True


def check_escalation(db: Session, row: Any) -> Alert | None:
    """Multi-stage attack: >= ESCALATION_MIN_RULES distinct rules on one entity."""
    from app.models import CyberAlert

    if row.rule_id == MULTI_STAGE:
        return None
    since = datetime.now(timezone.utc) - timedelta(seconds=settings.escalation_window_seconds)
    for column, entity_type, value in (
        (CyberAlert.ip_address, "ip", row.ip_address),
        (CyberAlert.user_id, "user", row.user_id),
        (CyberAlert.camera_id, "camera", row.camera_id),
    ):
        if not value:
            continue
        rules = sorted(set(db.scalars(
            select(CyberAlert.rule_id).where(
                column == value, CyberAlert.status != "resolved", CyberAlert.rule_id != MULTI_STAGE,
                CyberAlert.created_at >= since,
            )
        )))
        if len(rules) >= settings.escalation_min_rules:
            label = {"ip": "source", "user": "account", "camera": "camera"}[entity_type]
            pretty = ", ".join(r.removeprefix("RULE_").replace("_", " ").lower() for r in rules)
            return Alert(
                rule_id=MULTI_STAGE, severity=Severity.CRITICAL, entity_type=entity_type, entity_id=value,
                evidence={"rules": rules, "ip_address": row.ip_address if entity_type == "ip" else None,
                          "user_id": row.user_id if entity_type == "user" else None,
                          "camera_id": row.camera_id if entity_type == "camera" else None,
                          "window_seconds": settings.escalation_window_seconds},
                reason=f"Multi-stage attack on one {label}: {len(rules)} different detections within "
                f"{settings.escalation_window_seconds // 60} min ({pretty}).",
                confidence=0.9,
            )
    return None


def process_alerts(db: Session, alerts: list[Alert]) -> list[Any]:
    """Store alerts (grouped), add escalations, and return the rows that are new."""
    new_rows = []
    for alert in alerts:
        row, is_new = record_alert(db, alert)
        if is_new:
            new_rows.append(row)
        escalation = check_escalation(db, row)
        if escalation is not None:
            esc_row, esc_new = record_alert(db, escalation)
            if esc_new:
                new_rows.append(esc_row)
        if is_new:
            from app.detection.cyber_physical import check_cyber_alert

            linked = check_cyber_alert(db, row)
            if linked is not None:
                cp_row, cp_new = record_alert(db, linked)
                if cp_new:
                    new_rows.append(cp_row)
    return new_rows
