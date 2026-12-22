"""Suricata IDS bridge: follows eve.json and forwards alerts as NETWORK_ALERT events.

Run Suricata (or anything that writes Suricata-style eve.json, e.g. Security Onion)
on a port mirroring the camera network, then:

    npm run collector:suricata          (EVE_FILE=/var/log/suricata/eve.json)

Each `"event_type": "alert"` record becomes a NETWORK_ALERT whose source IP is the
attacker; when the destination is a registered camera the event carries its
camera_id and the alert is raised a level. Repeats of the same signature from the
same source within DEDUP_SECONDS (60) are folded into one event.
Environment: EVE_FILE, EVE_FROM_START=1 to process the existing file first.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import camera_hosts, post_event, setup_logging  # noqa: E402

log = logging.getLogger("suricata")
DEDUP_SECONDS = 60.0


def to_event(record: dict[str, Any], cameras: dict[str, str]) -> dict[str, Any] | None:
    if record.get("event_type") != "alert" or not isinstance(record.get("alert"), dict):
        return None
    alert = record["alert"]
    src, dest = record.get("src_ip"), record.get("dest_ip")
    camera_id = cameras.get(dest) or cameras.get(src)
    return {
        "event_type": "NETWORK_ALERT",
        "success": False,
        "ip_address": src,
        "camera_id": camera_id,
        "metadata": {
            "source": "suricata",
            "signature": str(alert.get("signature", ""))[:200],
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "ids_severity": alert.get("severity", 2),
            "dest_ip": dest,
            "dest_port": record.get("dest_port"),
            "proto": record.get("proto"),
            "ids_timestamp": record.get("timestamp"),
        },
    }


def follow(path: Path, from_start: bool) -> Iterator[str]:
    """Yield new lines as they are appended; survives log rotation."""
    while not path.exists():
        log.info("waiting for %s", path)
        time.sleep(5)
    f = path.open("r", encoding="utf-8", errors="replace")
    if not from_start:
        f.seek(0, os.SEEK_END)
    inode = path.stat().st_ino
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.5)
        try:
            if path.stat().st_ino != inode or path.stat().st_size < f.tell():  # rotated or truncated
                f.close()
                f = path.open("r", encoding="utf-8", errors="replace")
                inode = path.stat().st_ino
        except FileNotFoundError:
            pass


class Deduper:
    def __init__(self, window: float = DEDUP_SECONDS) -> None:
        self.window, self.seen = window, {}

    def should_send(self, event: dict[str, Any], now: float) -> bool:
        key = (event["ip_address"], event["metadata"].get("signature_id"), event.get("camera_id"))
        last = self.seen.get(key)
        self.seen[key] = now
        if len(self.seen) > 10000:
            self.seen = {k: t for k, t in self.seen.items() if now - t < self.window}
        return last is None or now - last >= self.window


def main() -> None:
    setup_logging()
    path = Path(os.environ.get("EVE_FILE", "/var/log/suricata/eve.json"))
    log.info("Following %s", path)
    cameras, refreshed, dedup = camera_hosts(), time.monotonic(), Deduper()
    for line in follow(path, os.environ.get("EVE_FROM_START") == "1"):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if time.monotonic() - refreshed > 60:
            cameras, refreshed = camera_hosts(), time.monotonic()
        event = to_event(record, cameras)
        if event and dedup.should_send(event, time.monotonic()) and post_event(event):
            log.info("%s -> %s: %s", event["ip_address"], event["metadata"]["dest_ip"], event["metadata"]["signature"])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
