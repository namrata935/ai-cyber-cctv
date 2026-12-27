"""Cyber-physical correlation: cyber alert + AI violence detection on one camera."""

from fastapi.testclient import TestClient

from app.config import settings

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}


def _register(client: TestClient, cam: str = "CAM-LOBBY", host: str = "10.20.0.5") -> None:
    r = client.put(f"/api/v1/cameras/{cam}", headers=ADMIN, json={"name": "Lobby", "stream_url": f"rtsp://{host}:554/s"})
    assert r.status_code in (200, 201), r.text


def _tamper(client: TestClient, cam: str = "CAM-LOBBY") -> None:
    r = client.post(f"/api/v1/cameras/{cam}/status", headers=INGEST,
                    json={"status": "tampered", "tamper_type": "blackout", "reason": "lens covered", "score": 0.95})
    assert r.status_code == 200, r.text


def _violence(client: TestClient, cam: str = "CAM-LOBBY") -> dict:
    r = client.post("/api/v1/physical-events", headers=ADMIN,
                    json={"camera_id": cam, "event_type": "violence_detected", "severity": "high", "score": 0.91,
                          "description": "Fight detected", "incident_ref": "INC-TEST"})
    assert r.status_code == 201, r.text
    return r.json()


def _linked(client: TestClient) -> list[dict]:
    return [a for a in client.get("/api/v1/alerts", headers=ADMIN).json() if a["rule_id"] == "RULE_CYBER_PHYSICAL"]


def test_cyber_attack_then_violence_is_linked(client: TestClient):
    _register(client)
    _tamper(client)
    assert _linked(client) == []
    body = _violence(client)
    linked = _linked(client)
    assert len(linked) == 1 and body["cyber_physical_alert"] == linked[0]["id"]
    a = linked[0]
    assert a["severity"] == "critical" and a["camera_id"] == "CAM-LOBBY"
    assert "RULE_CAMERA_TAMPERING" in a["evidence"]["cyber_rules"] and a["evidence"]["cyber_first"] is True
    assert a["evidence"]["physical_events"][0]["incident_ref"] == "INC-TEST"


def test_violence_then_cyber_attack_is_linked(client: TestClient):
    _register(client)
    _violence(client)
    assert _linked(client) == []
    _tamper(client)
    linked = _linked(client)
    assert len(linked) == 1 and linked[0]["evidence"]["cyber_first"] is False


def test_other_camera_or_harmless_event_not_linked(client: TestClient):
    _register(client)
    _register(client, "CAM-GATE", "10.20.0.6")
    _tamper(client, "CAM-GATE")
    _violence(client, "CAM-LOBBY")  # different camera
    r = client.post("/api/v1/physical-events", headers=ADMIN,
                    json={"camera_id": "CAM-GATE", "event_type": "motion", "severity": "low"})
    assert r.status_code == 201
    assert _linked(client) == []
