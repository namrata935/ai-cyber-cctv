"""DEMO_MODE=false hardening: demo routes hidden, ingestion keyed, no IP spoofing."""

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, insecure_default_secrets, settings
from app.privacy import hmac_hex

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}


@pytest.fixture()
def prod(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "demo_mode", False)


def _events(client: TestClient) -> list[dict]:
    return client.get("/api/v1/security-events", headers=ADMIN).json()


def test_demo_routes_hidden_and_not_logged(client: TestClient, prod):
    assert client.post("/api/v1/auth/login", json={"username": "a", "password": "correct"}).status_code == 404
    assert client.get("/api/v1/videos/vid-1").status_code == 404
    assert client.post("/api/v1/cameras/CAM-1/heartbeat").status_code == 404
    # A 404 on the old login path must not be recorded as a failed login.
    assert _events(client) == []


def test_ingest_requires_key(client: TestClient, prod):
    body = {"event_type": "LOGIN_FAILED", "username_attempted": "x", "success": False}
    assert client.post("/api/v1/security-events", json=body).status_code == 401
    bad = client.post("/api/v1/security-events", json=body, headers={"X-Ingest-Key": "nope"})
    assert bad.status_code == 401
    assert client.post("/api/v1/security-events", json=body, headers=INGEST).status_code == 200


def test_keyed_collector_may_report_end_user_ip(client: TestClient, prod):
    body = {"event_type": "LOGIN_FAILED", "ip_address": "10.0.0.7", "success": False}
    row = client.post("/api/v1/security-events", json=body, headers=INGEST).json()
    assert row["ip_address"] == hmac_hex("10.0.0.7", settings.cyber_hmac_secret)


def test_x_forwarded_for_ignored_from_untrusted_peer(client: TestClient, prod):
    body = {"event_type": "LOGIN_FAILED", "success": False}
    row = client.post(
        "/api/v1/security-events", json=body, headers={**INGEST, "X-Forwarded-For": "6.6.6.6"}
    ).json()
    assert row["ip_address"] == hmac_hex("testclient", settings.cyber_hmac_secret)


def test_x_forwarded_for_honoured_from_trusted_proxy(client: TestClient, prod, monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", "testclient")
    body = {"event_type": "LOGIN_FAILED", "success": False}
    row = client.post(
        "/api/v1/security-events", json=body, headers={**INGEST, "X-Forwarded-For": "6.6.6.6"}
    ).json()
    assert row["ip_address"] == hmac_hex("6.6.6.6", settings.cyber_hmac_secret)


def test_demo_mode_still_accepts_keyless_ingest(client: TestClient):
    body = {"event_type": "LOGIN_FAILED", "success": False}
    assert client.post("/api/v1/security-events", json=body).status_code == 200


def test_default_secrets_detected():
    assert set(insecure_default_secrets(Settings(_env_file=None))) == {
        "cyber_hmac_secret",
        "cyber_admin_api_key",
        "cyber_ingest_api_key",
    }
    strong = Settings(
        _env_file=None,
        cyber_hmac_secret="a" * 32,
        cyber_admin_api_key="b" * 32,
        cyber_ingest_api_key="c" * 32,
    )
    assert insecure_default_secrets(strong) == []
