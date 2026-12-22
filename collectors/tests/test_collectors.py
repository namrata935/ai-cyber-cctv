"""Parsers of the Phase 4 collectors (stdlib only)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import network_watch  # noqa: E402
import suricata_eve  # noqa: E402
import syslog_receiver  # noqa: E402

CAMS = {"192.168.1.64": "CAM-GATE"}


@pytest.mark.parametrize(
    "line, kind",
    [
        ("<134>Dec 22 10:01:02 IPC: Login failed, user: admin, from 192.168.1.99", "login_failed"),
        ("<11>web: Illegal login attempt user=root ip=10.0.0.5", "login_failed"),
        ("axis-cam httpd: authentication failure for user 'operator' from 203.0.113.7", "login_failed"),
        ("ONVIF: invalid password for user admin", "login_failed"),
        ("<134>Login success: user admin from 192.168.1.10", "login_success"),
        ("System reboot by user admin", "reboot"),
        ("Firmware upgrade started", "firmware_change"),
        ("Configuration changed: video encoding parameters", "config_change"),
        ("User account 'guest' added", "user_change"),
        ("Motion detection event on channel 1", None),
        ("NTP time synchronised", None),
    ],
)
def test_syslog_classify(line, kind):
    assert syslog_receiver.classify(line) == kind


def test_syslog_failed_login_uses_attacker_ip_and_camera():
    ev = syslog_receiver.to_event("<134>IPC: Login failed, user: admin, from 192.168.1.99", "192.168.1.64", CAMS)
    assert ev["event_type"] == "LOGIN_FAILED" and ev["success"] is False
    assert ev["username_attempted"] == "admin"
    assert ev["ip_address"] == "192.168.1.99"  # the client, not the camera
    assert ev["camera_id"] == "CAM-GATE"
    assert ev["metadata"]["device_ip"] == "192.168.1.64"


def test_syslog_config_change_event():
    ev = syslog_receiver.to_event("Configuration changed by admin", "192.168.1.64", CAMS)
    assert ev["event_type"] == "CAMERA_SYSLOG" and ev["metadata"]["kind"] == "config_change"
    assert syslog_receiver.to_event("heartbeat ok", "192.168.1.64", CAMS) is None


def test_suricata_alert_to_event_and_dedup():
    rec = {
        "timestamp": "2026-12-22T10:00:00.000+0000", "event_type": "alert", "src_ip": "203.0.113.9",
        "dest_ip": "192.168.1.64", "dest_port": 554, "proto": "TCP",
        "alert": {"signature": "ET SCAN Possible RTSP scan", "signature_id": 2010935, "category": "Attempted Information Leak", "severity": 2},
    }
    ev = suricata_eve.to_event(rec, CAMS)
    assert ev["event_type"] == "NETWORK_ALERT" and ev["ip_address"] == "203.0.113.9"
    assert ev["camera_id"] == "CAM-GATE" and ev["metadata"]["ids_severity"] == 2
    assert suricata_eve.to_event({"event_type": "flow"}, CAMS) is None

    d = suricata_eve.Deduper(window=60)
    assert d.should_send(ev, 0) and not d.should_send(ev, 30) and d.should_send(ev, 100)


WINDOWS_ARP = """
Interface: 192.168.1.4 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-11-22-33     dynamic
  192.168.1.64          bc-ad-28-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
LINUX_ARP = "? (10.0.0.1) at 00:11:22:33:44:55 [ether] on eth0\n? (10.0.0.9) at <incomplete> on eth0\n"


def test_parse_arp_windows_and_linux():
    win = network_watch.parse_arp(WINDOWS_ARP)
    assert {"ip": "192.168.1.1", "mac": "a4:2b:b0:11:22:33"} in win
    assert {"ip": "192.168.1.64", "mac": "bc:ad:28:aa:bb:cc"} in win
    assert all(d["mac"] != "ff:ff:ff:ff:ff:ff" for d in win)
    assert network_watch.parse_arp(LINUX_ARP) == [{"ip": "10.0.0.1", "mac": "00:11:22:33:44:55"}]
