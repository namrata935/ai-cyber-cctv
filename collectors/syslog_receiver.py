"""Syslog receiver: turns camera / NVR log lines into security events.

Point your cameras' "remote syslog server" setting (Hikvision, Dahua, Axis, Reolink
and most NVRs have one) at this machine, UDP port SYSLOG_PORT (default 5514; use
514 if your camera cannot change the port and nothing else is listening there):

    npm run collector:syslog

What it recognises (case-insensitive, vendor-neutral patterns):
    failed web/RTSP/ONVIF login   -> LOGIN_FAILED   (brute-force rules apply)
    successful login              -> LOGIN_SUCCESS
    reboot / config / firmware / user-account change -> CAMERA_SYSLOG (alert)

The sender's IP is matched to a registered camera through its stream URL host.
Lines that match nothing are ignored. Environment: SYSLOG_HOST (0.0.0.0), SYSLOG_PORT.
"""

from __future__ import annotations

import logging
import os
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import camera_hosts, post_event, setup_logging  # noqa: E402

log = logging.getLogger("syslog")

_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_USER = re.compile(
    r"\b(?:user(?:name)?|account)\s*(?:name)?\s*[:=]?\s*['\"\[]?"
    r"(?!(?:account|name|for|from|login|failed|success\w*)\b)([A-Za-z0-9._@-]{1,64})", re.I)
_FROM_IP = re.compile(rf"\b(?:from|ip|client|remote|src|source)\s*(?:ip|addr(?:ess)?)?\s*[:=]?\s*\[?{_IP}", re.I)
_PRI = re.compile(r"^<\d{1,3}>(?:\d\s)?")

# (kind, pattern). Order matters: failure before success ("login failed" contains "login").
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("login_failed", re.compile(
        r"(log\s*-?in|logon|auth\w*|password|credential)\W+(\w+\W+){0,3}(fail\w*|invalid|incorrect|wrong|denied|error|locked)"
        r"|(fail\w*|invalid|incorrect|wrong|illegal|denied)\W+(\w+\W+){0,3}(log\s*-?in|logon|auth\w*|password|user)", re.I)),
    ("login_success", re.compile(r"(log\s*-?in|logon|auth\w*)\W+(\w+\W+){0,2}(success\w*|succeed\w*|ok\b|accepted)", re.I)),
    ("firmware_change", re.compile(r"(firmware|upgrade|update)\W+(\w+\W+){0,3}(start\w*|success\w*|complet\w*|upgrad\w*|install\w*)", re.I)),
    ("user_change", re.compile(r"(add|delet|remov|creat|modif)\w*\W+(\w+\W+){0,2}(user|account)|(user|account|password)\W+(\w+\W+){0,2}(add|delet|remov|creat|chang|modif)\w*", re.I)),
    ("config_change", re.compile(r"(config\w*|parameter|setting)\W+(\w+\W+){0,3}(chang\w*|modif\w*|import\w*|restor\w*|saved|updat\w*)", re.I)),
    ("reboot", re.compile(r"\b(reboot\w*|restart\w*|power\W+on|system\W+start\w*|cold\W+start)\b", re.I)),
]


def classify(message: str) -> str | None:
    for kind, pattern in _PATTERNS:
        if pattern.search(message):
            return kind
    return None


def to_event(message: str, sender_ip: str, cameras: dict[str, str]) -> dict[str, Any] | None:
    """Build a security event for one syslog line, or None if it is not interesting."""
    text = _PRI.sub("", message.strip())[:1000]
    kind = classify(text)
    if kind is None:
        return None
    camera_id = cameras.get(sender_ip)
    user = (m.group(1) for m in [_USER.search(text)] if m)
    user = next(user, None)
    origin = _FROM_IP.search(text)
    client_ip = origin.group(1) if origin else None
    meta = {"source": "camera-syslog", "device_ip": sender_ip, "message": text[:300], "kind": kind}

    if kind in ("login_failed", "login_success"):
        ok = kind == "login_success"
        return {
            "event_type": "LOGIN_SUCCESS" if ok else "LOGIN_FAILED",
            "success": ok,
            "username_attempted": user,
            "user_id": user if ok else None,
            # The attacker is whoever logged in, not the camera that logged it.
            "ip_address": client_ip or sender_ip,
            "camera_id": camera_id,
            "metadata": meta,
        }
    return {
        "event_type": "CAMERA_SYSLOG",
        "success": True,
        "username_attempted": user,
        "ip_address": sender_ip,
        "camera_id": camera_id,
        "metadata": meta,
    }


def main() -> None:
    setup_logging()
    host = os.environ.get("SYSLOG_HOST", "0.0.0.0")
    port = int(os.environ.get("SYSLOG_PORT", "5514"))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.settimeout(1.0)
    log.info("Listening for camera syslog on udp://%s:%s", host, port)
    cameras, refreshed = camera_hosts(), time.monotonic()
    while True:
        try:
            data, (sender, _) = sock.recvfrom(8192)
        except socket.timeout:
            continue
        except KeyboardInterrupt:
            break
        if time.monotonic() - refreshed > 60:
            cameras, refreshed = camera_hosts(), time.monotonic()
        event = to_event(data.decode("utf-8", "replace"), sender, cameras)
        if event and post_event(event):
            log.info("%s from %s%s", event["event_type"], sender,
                     f" ({event['camera_id']})" if event.get("camera_id") else "")


if __name__ == "__main__":
    main()
