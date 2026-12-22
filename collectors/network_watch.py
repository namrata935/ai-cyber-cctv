"""Network watcher: inventories devices on the camera network from the ARP table.

    npm run collector:network           (NETWORK_CIDR=192.168.1.0/24)

Every SCAN_SECONDS (60) it nudges every address in NETWORK_CIDR with one tiny UDP
packet (so the OS resolves their MACs; no ping, no port scan), reads the system ARP
table and reports the (IP, MAC) pairs inside the network to the backend. The first
report becomes the baseline; afterwards the backend alerts on unknown devices and on
an IP whose MAC changes (ARP spoofing or a swapped camera).

Leave NETWORK_CIDR unset to report only what is already in the ARP table.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import api, setup_logging  # noqa: E402

log = logging.getLogger("network")
_LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\D+?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
MAX_SWEEP = 1024


def parse_arp(text: str) -> list[dict[str, str]]:
    """Parse `arp -a` (Windows, macOS, Linux) or /proc/net/arp output."""
    out, seen = [], set()
    for ip, mac in _LINE.findall(text):
        mac = mac.lower().replace("-", ":")
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or (ip, mac) in seen:
            continue
        seen.add((ip, mac))
        out.append({"ip": ip, "mac": mac})
    return out


def read_arp_table() -> list[dict[str, str]]:
    proc = Path("/proc/net/arp")
    if proc.exists():
        return parse_arp(proc.read_text())
    res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=20)
    return parse_arp(res.stdout)


def nudge(network: ipaddress.IPv4Network) -> None:
    """Send one empty UDP datagram to the discard port of each host: this makes the
    OS ARP for them, filling the table without pinging or scanning anything."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for host in list(network.hosts())[:MAX_SWEEP]:
            try:
                sock.sendto(b"", (str(host), 9))
            except OSError:
                pass
    finally:
        sock.close()
    time.sleep(2)  # let ARP replies arrive


def main() -> None:
    setup_logging()
    cidr = os.environ.get("NETWORK_CIDR")
    network = ipaddress.ip_network(cidr, strict=False) if cidr else None
    interval = float(os.environ.get("SCAN_SECONDS", "60"))
    log.info("Watching %s every %ss", network or "the ARP table", int(interval))
    while True:
        if network:
            nudge(network)
        devices = [d for d in read_arp_table() if network is None or ipaddress.ip_address(d["ip"]) in network]
        try:
            res = api("POST", "/network/observations", {"network": str(network) if network else None, "devices": devices})
            note = "baseline recorded" if res.get("baseline") else (
                f"{len(res['new_devices'])} new, {len(res['mac_changes'])} MAC changes")
            log.info("%d devices reported (%s)", res.get("seen", 0), note)
        except OSError as exc:
            log.warning("cannot report to the backend (%s)", exc)
        time.sleep(interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
