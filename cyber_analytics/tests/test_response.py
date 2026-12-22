"""Phase 6: response actions (notify, block, lock, bookmark), audit log and policy."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

from app.config import settings

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}


class _Recorder(BaseHTTPRequestHandler):
    """Stands in for a chat webhook and for the VMS auth server."""

    received: list = []
    users = {"alice"}

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).received.append((self.path, dict(self.headers), body))
        if self.path.endswith("/admin/lock") and body.get("username") not in self.users:
            self.send_response(404)
        else:
            self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


@pytest.fixture()
def fake_server(monkeypatch: pytest.MonkeyPatch):
    _Recorder.received = []
    server = HTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(settings, "notify_webhook_url", f"{base}/hook")
    monkeypatch.setattr(settings, "vms_auth_url", f"{base}/api/auth")
    monkeypatch.setattr(settings, "response_async", False)
    yield _Recorder
    server.shutdown()


def _brute_force(client: TestClient, ip: str = "198.51.100.77", user: str = "alice") -> dict:
    for _ in range(6):
        client.post("/api/v1/security-events", headers=INGEST,
                    json={"event_type": "LOGIN_FAILED", "username_attempted": user, "ip_address": ip, "success": False})
    alerts = client.get("/api/v1/alerts?rule_id=RULE_BRUTE_FORCE", headers=ADMIN).json()
    return next(a for a in alerts if a["entity_type"] == "ip")


def _actions(client: TestClient) -> list[dict]:
    return client.get("/api/v1/response/actions", headers=ADMIN).json()


def test_high_alert_auto_notifies_webhook(client: TestClient, fake_server):
    alert = _brute_force(client)
    hooks = [b for p, _, b in fake_server.received if p == "/hook"]
    assert len(hooks) >= 1 and "RULE_BRUTE_FORCE" in hooks[0]["text"]
    notify = [a for a in _actions(client) if a["action"] == "notify" and a["alert_id"] == alert["id"]]
    assert notify and notify[0]["status"] == "done" and notify[0]["mode"] == "auto"
    # Auto block is opt-in: nothing blocked yet.
    assert client.get("/api/v1/response/blocklist", headers=ADMIN).json() == []


def test_notify_skipped_without_channel(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "response_async", False)
    _brute_force(client)
    notify = [a for a in _actions(client) if a["action"] == "notify"]
    assert notify and all(a["status"] == "skipped" for a in notify)


def test_manual_block_is_enforced_and_can_be_lifted(client: TestClient, fake_server):
    alert = _brute_force(client, ip="198.51.100.88")
    res = client.post(f"/api/v1/response/alerts/{alert['id']}/block_ip", headers=ADMIN)
    assert res.status_code == 200 and res.json()["status"] == "done"
    assert res.json()["target"] == "198.51.100.0/24"  # shown masked, never raw

    check = client.get("/api/v1/response/blocked?ip=198.51.100.88", headers=INGEST).json()
    assert check["blocked"] is True and "RULE_BRUTE_FORCE" in check["reason"]
    assert client.get("/api/v1/response/blocked?ip=198.51.100.89", headers=INGEST).json()["blocked"] is False
    assert client.get("/api/v1/response/blocked?ip=198.51.100.88").status_code == 401

    blocks = client.get("/api/v1/response/blocklist", headers=ADMIN).json()
    assert len(blocks) == 1
    client.delete(f"/api/v1/response/blocklist/{blocks[0]['id']}", headers=ADMIN)
    assert client.get("/api/v1/response/blocked?ip=198.51.100.88", headers=INGEST).json()["blocked"] is False
    assert [a["action"] for a in _actions(client)][:2] == ["unblock_ip", "block_ip"]


def test_auto_block_when_enabled(client: TestClient, fake_server, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "response_auto_block", True)
    _brute_force(client, ip="203.0.113.99")
    assert client.get("/api/v1/response/blocked?ip=203.0.113.99", headers=INGEST).json()["blocked"] is True


def test_lock_user_calls_auth_server(client: TestClient, fake_server):
    # The same user signing in from two addresses at once: impossible access, a user-scoped alert.
    for ip in ("10.1.1.1", "10.2.2.2"):
        client.post("/api/v1/security-events", headers=INGEST, json={
            "event_type": "LOGIN_SUCCESS", "user_id": "alice", "username_attempted": "alice", "ip_address": ip})
    impossible = client.get("/api/v1/alerts?rule_id=RULE_IMPOSSIBLE_ACCESS", headers=ADMIN).json()[0]
    assert impossible["user_id"] == "alice"

    res = client.post(f"/api/v1/response/alerts/{impossible['id']}/lock_user", headers=ADMIN).json()
    assert res["status"] == "done" and res["target"] == "alice"
    path, headers, body = next(r for r in fake_server.received if r[0] == "/api/auth/admin/lock")
    assert body["username"] == "alice" and body["minutes"] == settings.response_lock_minutes
    assert headers["X-Ingest-Key"] == settings.cyber_ingest_api_key


def test_unknown_user_lock_is_logged_as_failed(client: TestClient, fake_server):
    client.post("/api/v1/security-events", headers=INGEST, json={
        "event_type": "LOGIN_SUCCESS", "user_id": "mallory", "ip_address": "10.1.1.1"})
    client.post("/api/v1/security-events", headers=INGEST, json={
        "event_type": "LOGIN_SUCCESS", "user_id": "mallory", "ip_address": "10.2.2.2"})
    alert = client.get("/api/v1/alerts?rule_id=RULE_IMPOSSIBLE_ACCESS", headers=ADMIN).json()[0]
    res = client.post(f"/api/v1/response/alerts/{alert['id']}/lock_user", headers=ADMIN).json()
    assert res["status"] == "failed" and "No such account" in res["detail"]


def test_camera_alert_bookmarks_footage_and_rejects_bad_actions(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "response_async", False)
    client.put("/api/v1/cameras/CAM-R1", headers=ADMIN, json={"name": "Door", "stream_url": "rtsp://10.0.0.5/s"})
    client.post("/api/v1/cameras/CAM-R1/status", headers=INGEST, json={"status": "online"})
    client.post("/api/v1/cameras/CAM-R1/status", headers=INGEST,
                json={"status": "tampered", "tamper_type": "blackout", "reason": "covered"})
    alert = client.get("/api/v1/alerts?rule_id=RULE_CAMERA_TAMPERING", headers=ADMIN).json()[0]

    marks = client.get("/api/v1/response/bookmarks?camera_id=CAM-R1", headers=ADMIN).json()
    assert len(marks) == 1 and marks[0]["alert_id"] == alert["id"]

    info = client.get(f"/api/v1/response/alerts/{alert['id']}/actions", headers=ADMIN).json()
    assert info["available"] == ["notify", "bookmark"]
    assert client.post(f"/api/v1/response/alerts/{alert['id']}/lock_user", headers=ADMIN).status_code == 422
    assert client.post(f"/api/v1/response/alerts/{alert['id']}/explode", headers=ADMIN).status_code == 422


def test_response_config_shows_no_secrets(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "telegram_bot_token", "123:secret-token")
    monkeypatch.setattr(settings, "telegram_chat_id", "42")
    cfg = client.get("/api/v1/response/config", headers=ADMIN).json()
    assert cfg["notification_channels"] == ["telegram"] and "secret-token" not in json.dumps(cfg)
