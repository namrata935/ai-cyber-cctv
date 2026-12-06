"""Insider-threat view: who accessed footage they have no reason to see."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from statistics import median
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.correlation.common import (
    is_off_shift, is_out_of_scope, load_cameras, load_profiles, norm_ts, zone_of,
)
from app.correlation.risk import band
from app.models import EventType, SecurityEvent

_ACCESS = {EventType.VIDEO_VIEW.value, EventType.VIDEO_DOWNLOAD.value}


def compute_insider_report(db: Session, days: int = 7, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    cams, profiles = load_cameras(db), load_profiles(db)

    per_user: dict[str, dict[str, Any]] = {}
    for e in db.scalars(select(SecurityEvent).where(SecurityEvent.timestamp >= since).order_by(SecurityEvent.timestamp)):
        if not e.user_id or (e.event_type not in _ACCESS and e.event_type != EventType.PERMISSION_DENIED.value):
            continue
        u = per_user.setdefault(e.user_id, {"views": 0, "downloads": 0, "denied": 0, "oos_views": 0, "oos_downloads": 0,
                                            "off_shift": 0, "cameras": set(), "flagged": []})
        profile, zone = profiles.get(e.user_id), zone_of(e.camera_id, cams, e.event_metadata)
        if e.event_type == EventType.PERMISSION_DENIED.value:
            u["denied"] += 1
            continue
        is_dl = e.event_type == EventType.VIDEO_DOWNLOAD.value
        u["downloads" if is_dl else "views"] += 1
        if e.camera_id:
            u["cameras"].add(e.camera_id)
        reasons = []
        if is_out_of_scope(profile, zone):
            u["oos_downloads" if is_dl else "oos_views"] += 1
            reasons.append(f"zone '{zone}' is not assigned to this user")
        if is_off_shift(profile, e.timestamp):
            u["off_shift"] += 1
            reasons.append(f"outside shift ({profile.shift_start_hour:02d}:00-{profile.shift_end_hour:02d}:00 UTC)")
        if reasons:
            u["flagged"].append({"timestamp": norm_ts(e.timestamp).isoformat(), "action": "download" if is_dl else "view",
                                 "camera_id": e.camera_id, "zone": zone, "video_id": e.video_id, "reasons": reasons})

    # Volume baseline: compare against the median of peers with the same role.
    totals = {uid: d["views"] + d["downloads"] for uid, d in per_user.items()}
    rows: list[dict[str, Any]] = []
    for uid, d in per_user.items():
        profile = profiles.get(uid)
        peers = [totals[o] for o, p in profiles.items() if o != uid and o in totals and profile and p.role == profile.role]
        peer_median = median(peers) if peers else None
        volume_anomaly = peer_median is not None and totals[uid] >= 10 and totals[uid] > 3 * max(peer_median, 1)

        score = min(100, d["oos_views"] * 6 + d["oos_downloads"] * 12 + d["off_shift"] * 4 + d["denied"] * 5
                    + (10 if volume_anomaly else 0) + (0 if profile else 5))
        flags = []
        if d["oos_views"] or d["oos_downloads"]:
            flags.append(f"{d['oos_views']} views and {d['oos_downloads']} downloads outside assigned zones")
        if d["off_shift"]:
            flags.append(f"{d['off_shift']} accesses outside shift hours")
        if d["denied"]:
            flags.append(f"{d['denied']} permission-denied attempts")
        if volume_anomaly:
            flags.append(f"viewing volume {totals[uid]} vs peer median {peer_median:g}")
        if not profile:
            flags.append("no access profile on record")
        rows.append({
            "user_id": uid, "role": profile.role if profile else None,
            "authorized_zones": list(profile.authorized_zones) if profile else [],
            "score": score, "level": band(score), "flags": flags,
            "views": d["views"], "downloads": d["downloads"], "denied": d["denied"],
            "out_of_scope_views": d["oos_views"], "out_of_scope_downloads": d["oos_downloads"],
            "off_shift_accesses": d["off_shift"], "distinct_cameras": len(d["cameras"]),
            "flagged_accesses": d["flagged"][-20:],
        })
    rows.sort(key=lambda r: r["score"], reverse=True)
    return rows
