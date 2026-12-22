"""Phase 4: device inventory, ARP spoofing, IDS and camera syslog rules."""

from fastapi.testclient import TestClient

from app.config import settings

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}


def _observe(client: TestClient, devices: list[dict]) -> dict:
    res = client.post("/api/v1/network/observations", headers=INGEST,
                      json={"network": "192.168.1.0/24", "devices": devices})
    assert res.status_code == 200, res.text
    return res.json()


def _rules(client: TestClient) -> list[str]:
    return [a["rule_id"] for a in client.get("/api/v1/alerts", headers=ADMIN).json()]


def test_observations_need_ingest_key(client: TestClient):
    assert client.post("/api/v1/network/observations", json={"devices": []}).status_code == 401


def test_baseline_then_new_device_and_mac_change(client: TestClient):
    client.put("/api/v1/cameras/CAM-GATE", headers=ADMIN,
               json={"name": "Gate", "zone": "Perimeter", "stream_url": "rtsp://192.168.1.64/live"})
    first = _observe(client, [{"ip": "192.168.1.1", "mac": "A4-2B-B0-11-22-33"},
                              {"ip": "192.168.1.64", "mac": "bc:ad:28:aa:bb:cc"}])
    assert first["baseline"] is True and first["new_devices"] == []
    assert _rules(client) == []

    second = _observe(client, [{"ip": "192.168.1.1", "mac": "a4:2b:b0:11:22:33"},
                               {"ip": "192.168.1.64", "mac": "de:ad:be:ef:00:01"},  # camera IP, new MAC
                               {"ip": "192.168.1.77", "mac": "02:42:ac:11:00:02"}])  # stranger
    assert sorted(second["new_devices"]) == ["02:42:ac:11:00:02", "de:ad:be:ef:00:01"]
    assert second["mac_changes"] == [{"ip": "192.168.1.64", "old_mac": "bc:ad:28:aa:bb:cc", "new_mac": "de:ad:be:ef:00:01"}]

    alerts = client.get("/api/v1/alerts", headers=ADMIN).json()
    spoof = next(a for a in alerts if a["rule_id"] == "RULE_ARP_SPOOF")
    assert spoof["severity"] == "critical" and spoof["camera_id"] == "CAM-GATE"
    assert [a["rule_id"] for a in alerts].count("RULE_ROGUE_DEVICE") == 2

    # Seen again: no new alerts.
    third = _observe(client, [{"ip": "192.168.1.77", "mac": "02:42:ac:11:00:02"}])
    assert third["new_devices"] == [] and third["mac_changes"] == []

    devices = client.get("/api/v1/network/devices", headers=ADMIN).json()
    assert {d["mac"]: d["approved"] for d in devices}["a4:2b:b0:11:22:33"] is True
    approved = client.patch("/api/v1/network/devices/02-42-AC-11-00-02", headers=ADMIN,
                            json={"approved": True, "label": "Guard laptop"}).json()
    assert approved["approved"] is True and approved["label"] == "Guard laptop"


def test_broadcast_and_bad_macs_ignored(client: TestClient):
    res = _observe(client, [{"ip": "192.168.1.255", "mac": "ff:ff:ff:ff:ff:ff"},
                            {"ip": "224.0.0.22", "mac": "01:00:5e:00:00:16"},
                            {"ip": "192.168.1.9", "mac": "nonsense"}])
    assert res["seen"] == 0


def test_ids_alert_against_camera_is_raised_a_level(client: TestClient):
    body = {"event_type": "NETWORK_ALERT", "ip_address": "203.0.113.9", "camera_id": "CAM-GATE", "success": False,
            "metadata": {"source": "suricata", "signature": "ET SCAN RTSP scan", "ids_severity": 2}}
    assert client.post("/api/v1/security-events", headers=INGEST, json=body).status_code == 200
    alert = client.get("/api/v1/alerts", headers=ADMIN).json()[0]
    assert alert["rule_id"] == "RULE_NETWORK_THREAT" and alert["severity"] == "high"
    assert "ET SCAN RTSP scan" in alert["explanation"]


def test_camera_syslog_change_alert_and_no_false_heartbeat_alert(client: TestClient):
    body = {"event_type": "CAMERA_SYSLOG", "ip_address": "192.168.1.64", "camera_id": "CAM-GATE",
            "metadata": {"source": "camera-syslog", "kind": "firmware_change", "message": "Firmware upgrade started"}}
    client.post("/api/v1/security-events", headers=INGEST, json=body)
    assert _rules(client) == ["RULE_CAMERA_CONFIG_CHANGE"]  # and not a "heartbeat missing" alert
