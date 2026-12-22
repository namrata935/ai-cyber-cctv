"""Shared helpers for collectors: talking to the cyber-analytics backend.

Collectors only need the Python standard library (except the camera monitor,
which needs OpenCV). Environment:
    CYBER_API_URL         default http://127.0.0.1:8001/api/v1
    CYBER_INGEST_API_KEY  default dev-ingest-key
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any

API = os.environ.get("CYBER_API_URL", "http://127.0.0.1:8001/api/v1").rstrip("/")
INGEST_KEY = os.environ.get("CYBER_INGEST_API_KEY", "dev-ingest-key")

log = logging.getLogger("collector")


def api(method: str, path: str, body: Any = None, timeout: float = 5) -> Any:
    req = urllib.request.Request(
        f"{API}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY},
    )
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return json.loads(res.read() or b"null")


def post_event(event: dict[str, Any]) -> bool:
    """POST one security event. Returns False (and logs) when the backend is unreachable."""
    try:
        api("POST", "/security-events", event)
        return True
    except urllib.error.HTTPError as exc:
        log.warning("backend rejected %s (HTTP %s)", event.get("event_type"), exc.code)
    except OSError as exc:
        log.warning("cyber backend unreachable at %s (%s)", API, exc)
    return False


def camera_hosts() -> dict[str, str]:
    """IP/hostname -> camera_id for registered cameras (empty if the backend is down)."""
    try:
        return {c["host"]: c["camera_id"] for c in api("GET", "/collector/cameras") if c.get("host")}
    except (OSError, ValueError):
        return {}


def setup_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
