"""Camera registry, monitor status reports, tamper alerts and the stale-camera scanner."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app import database
from app.camera_health import mask_stream_url, scan_stale_cameras
from app.config import settings
from app.models import CameraStream

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}
URL = "rtsp://admin:s3cret@192.168.1.50:554/stream1"


def _register(client: TestClient, cam_id: str = "CAM-LAB-1", url: str | None = URL) -> dict:
    res = client.put(f"/api/v1/cameras/{cam_id}", headers=ADMIN,
                     json={"name": "Lab door", "zone": "Lab", "stream_url": url})
    assert res.status_code == 200, res.text
    return res.json()


def _report(client: TestClient, status: str, cam_id: str = "CAM-LAB-1", **extra) -> dict:
    res = client.post(f"/api/v1/cameras/{cam_id}/status", headers=INGEST, json={"status": status, **extra})
    assert res.status_code == 200, res.text
    return res.json()


def _events(client: TestClient) -> list[dict]:
    return client.get("/api/v1/security-events", headers=ADMIN).json()


def _alerts(client: TestClient) -> list[dict]:
    return client.get("/api/v1/alerts", headers=ADMIN).json()


def test_password_is_masked_for_admins_but_given_to_collector(client: TestClient):
    cam = _register(client)
    assert cam["stream_url_masked"] == "rtsp://admin:***@192.168.1.50:554/stream1"
    assert cam["stream_credentials"] is True and cam["stream_encrypted"] is False
    assert "s3cret" not in str(client.get("/api/v1/cameras", headers=ADMIN).json())

    assert client.get("/api/v1/collector/cameras").status_code == 401
    listed = client.get("/api/v1/collector/cameras", headers=INGEST).json()
    assert listed == [{"camera_id": "CAM-LAB-1", "stream_url": URL, "host": "192.168.1.50"}]


def test_camera_admin_endpoints_need_admin_key(client: TestClient):
    assert client.get("/api/v1/cameras").status_code == 403
    assert client.put("/api/v1/cameras/X", json={"name": "x"}).status_code == 403
    assert client.post("/api/v1/cameras/X/status", json={"status": "online"}).status_code == 401
    # Rejected admin calls must not pollute the event log with PERMISSION_DENIED events.
    assert _events(client) == []


def test_camera_without_stream_is_unmonitored(client: TestClient):
    cam = _register(client, "CAM-NOSTREAM", url=None)
    assert cam["status"] == "unmonitored" and cam["monitored"] is False


def test_online_then_offline_emits_one_event_per_change(client: TestClient):
    _register(client)
    assert _report(client, "online", width=1280, height=720, fps=15)["changed"] is True
    assert _report(client, "online")["changed"] is False  # repeated report: no new event
    assert _report(client, "offline", reason="RTSP connection refused")["changed"] is True
    assert _report(client, "offline")["changed"] is False

    types = [e["event_type"] for e in _events(client)]
    assert types.count("CAMERA_HEARTBEAT") == 1
    assert types.count("CAMERA_OFFLINE") == 1
    alerts = _alerts(client)
    assert [a["rule_id"] for a in alerts] == ["RULE_CAMERA_TAMPERING"]
    assert alerts[0]["camera_id"] == "CAM-LAB-1"

    cam = next(c for c in client.get("/api/v1/cameras", headers=ADMIN).json() if c["camera_id"] == "CAM-LAB-1")
    assert cam["status"] == "offline"
    assert cam["status_reason"] == "RTSP connection refused"
    assert cam["resolution"] == "1280x720"
    assert cam["open_alerts"] == 1


def test_tamper_creates_alert_and_physical_event(client: TestClient):
    _register(client)
    _report(client, "online")
    _report(client, "tampered", tamper_type="blackout", score=0.97, reason="Image went black (mean 4/255)")

    tamper = [e for e in _events(client) if e["event_type"] == "CAMERA_TAMPER"]
    assert len(tamper) == 1 and tamper[0]["metadata"]["tamper_type"] == "blackout"
    alert = next(a for a in _alerts(client) if a["rule_id"] == "RULE_CAMERA_TAMPERING")
    assert alert["severity"] == "critical"
    assert "blackout" in alert["explanation"]

    phys = client.get("/api/v1/physical-events", headers=ADMIN).json()
    assert phys[0]["event_type"] == "camera_tamper" and phys[0]["zone"] == "Lab"


def test_tamper_after_failed_logins_is_a_cross_domain_story(client: TestClient):
    _register(client)
    _report(client, "online")
    client.post("/api/v1/security-events", headers=INGEST,
                json={"event_type": "LOGIN_FAILED", "username_attempted": "admin", "success": False})
    _report(client, "tampered", tamper_type="scene_changed", score=0.8, reason="Camera view moved")
    stories = client.get("/api/v1/correlation/timeline?hours=1", headers=ADMIN).json()["stories"]
    assert any(s["cross_domain"] and "CAM-LAB-1" in s["cameras"] for s in stories)


def test_changing_stream_url_resets_state(client: TestClient):
    _register(client)
    _report(client, "offline")
    cam = _register(client, url="rtsps://cam.local/live")
    assert cam["status"] == "unknown" and cam["stream_encrypted"] is True


def test_scanner_marks_silent_cameras_offline(client: TestClient):
    _register(client)
    _report(client, "online")
    db = database.SessionLocal()
    try:
        assert scan_stale_cameras(db) == []  # just reported
        later = datetime.now(timezone.utc) + timedelta(seconds=settings.camera_offline_timeout_seconds + 5)
        assert scan_stale_cameras(db, now=later) == ["CAM-LAB-1"]
        assert scan_stale_cameras(db, now=later) == []  # already offline: no repeat
        stream = db.get(CameraStream, "CAM-LAB-1")
        assert stream.status == "offline" and "No report from the camera monitor" in stream.status_reason
    finally:
        db.close()
    assert [e["event_type"] for e in _events(client)].count("CAMERA_OFFLINE") == 1


def test_delete_camera(client: TestClient):
    _register(client)
    assert client.delete("/api/v1/cameras/CAM-LAB-1", headers=ADMIN).status_code == 200
    assert client.get("/api/v1/collector/cameras", headers=INGEST).json() == []
    assert client.delete("/api/v1/cameras/CAM-LAB-1", headers=ADMIN).status_code == 404


def test_mask_stream_url_variants():
    assert mask_stream_url("rtsp://cam/stream") == "rtsp://cam/stream"
    assert mask_stream_url("0") == "0"
    assert mask_stream_url(None) is None
