"""Device inventory for the camera network, fed by collectors/network_watch.py.

The watcher reports every (IP, MAC) pair it sees. The first report on an empty
inventory is taken as the baseline (no alerts). After that:

    unknown MAC appears              -> DEVICE_JOINED_VLAN  (RULE_ROGUE_DEVICE)
    known IP answers with a new MAC  -> DEVICE_MAC_CHANGED  (RULE_ARP_SPOOF)
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.events import log_security_event
from app.models import CameraStream, EventType, NetworkDevice

_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
WATCHER_IP = "network-watch"


def normalize_mac(mac: str) -> str | None:
    m = mac.strip().lower().replace("-", ":")
    if not _MAC_RE.match(m):
        return None
    first = int(m[:2], 16)
    if m == "ff:ff:ff:ff:ff:ff" or first & 1:  # broadcast / multicast
        return None
    return m


def stream_host(url: str | None) -> str | None:
    if not url or "://" not in url:
        return None
    return urlsplit(url).hostname


def camera_hosts(db: Session) -> dict[str, str]:
    """IP/hostname -> camera_id, from the registered stream URLs."""
    out: dict[str, str] = {}
    for s in db.scalars(select(CameraStream).where(CameraStream.stream_url.is_not(None))):
        host = stream_host(s.stream_url)
        if host:
            out[host] = s.camera_id
    return out


def record_observations(db: Session, devices: list[dict[str, str]], network: str | None = None,
                        now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    baseline = (db.scalar(select(func.count()).select_from(NetworkDevice)) or 0) == 0
    cams = camera_hosts(db)
    by_ip = {d.ip: d for d in db.scalars(select(NetworkDevice))}
    new, changed, seen = [], [], 0

    for raw in devices:
        mac, ip = normalize_mac(str(raw.get("mac", ""))), str(raw.get("ip", "")).strip()
        if not mac or not ip:
            continue
        seen += 1
        cam_id = cams.get(ip)
        row = db.get(NetworkDevice, mac)
        previous_at_ip = by_ip.get(ip)

        if row is None:
            row = NetworkDevice(mac=mac, ip=ip, first_seen=now, last_seen=now, approved=baseline, camera_id=cam_id)
            db.add(row)
            if not baseline:
                new.append(row)
        else:
            row.last_seen, row.camera_id = now, cam_id or row.camera_id
            row.ip = ip

        if previous_at_ip is not None and previous_at_ip.mac != mac and not baseline:
            changed.append((ip, previous_at_ip.mac, mac, cam_id))
        by_ip[ip] = row
    db.commit()

    for row in new:
        log_security_event(
            db, event_type=EventType.DEVICE_JOINED_VLAN, ip_address=WATCHER_IP, camera_id=row.camera_id,
            success=False, timestamp=now,
            metadata={"source": "network-watch", "mac": row.mac, "device_ip": row.ip,
                      "vendor_oui": row.mac[:8], "network": network},
        )
    for ip, old_mac, new_mac, cam_id in changed:
        log_security_event(
            db, event_type=EventType.DEVICE_MAC_CHANGED, ip_address=WATCHER_IP, camera_id=cam_id,
            success=False, timestamp=now,
            metadata={"source": "network-watch", "device_ip": ip, "old_mac": old_mac, "new_mac": new_mac,
                      "network": network},
        )
    return {"seen": seen, "baseline": baseline, "new_devices": [r.mac for r in new],
            "mac_changes": [{"ip": c[0], "old_mac": c[1], "new_mac": c[2]} for c in changed]}
