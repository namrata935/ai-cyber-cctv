"""Phase 5: alert grouping, multi-stage escalation and live Isolation Forest scoring."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.events import log_security_event
from app.ml.live import MLAnomalyDetector, live_scorer

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
INGEST = {"X-Ingest-Key": settings.cyber_ingest_api_key}


def _fail(client: TestClient, ip: str, user: str = "admin") -> None:
    client.post("/api/v1/security-events", headers=INGEST,
                json={"event_type": "LOGIN_FAILED", "username_attempted": user, "ip_address": ip, "success": False})


def _alerts(client: TestClient, rule: str | None = None) -> list[dict]:
    rows = client.get("/api/v1/alerts", headers=ADMIN).json()
    return [a for a in rows if rule is None or a["rule_id"] == rule]


def test_repeated_brute_force_is_one_grouped_alert(client: TestClient):
    for _ in range(12):
        _fail(client, "198.51.100.5", user="victim")
    by_ip = [a for a in _alerts(client, "RULE_BRUTE_FORCE") if a["entity_type"] == "ip"]
    assert len(by_ip) == 1
    assert by_ip[0]["evidence"]["occurrences"] == 7  # fires on attempts 6..12
    assert "12 failed logins" in by_ip[0]["explanation"]  # explanation follows the latest attempt


def test_resolved_alert_is_not_reused(client: TestClient):
    for _ in range(6):
        _fail(client, "198.51.100.6", user="u1")
    first = next(a for a in _alerts(client, "RULE_BRUTE_FORCE") if a["entity_type"] == "ip")
    client.patch(f"/api/v1/alerts/{first['id']}/status", headers=ADMIN, json={"status": "resolved"})
    _fail(client, "198.51.100.6", user="u1")
    by_ip = [a for a in _alerts(client, "RULE_BRUTE_FORCE") if a["entity_type"] == "ip"]
    assert len(by_ip) == 2


def test_three_different_detections_on_one_ip_escalate(client: TestClient):
    ip = "203.0.113.50"
    client.post("/api/v1/security-events", headers=INGEST, json={
        "event_type": "NETWORK_ALERT", "ip_address": ip, "success": False,
        "metadata": {"signature": "ET SCAN Nmap", "ids_severity": 2}})
    for user in ("a", "b", "c", "d", "e", "f"):
        _fail(client, ip, user=user)  # brute force (6 from one IP) + credential stuffing (many users)
    multi = _alerts(client, "RULE_MULTI_STAGE")
    assert len(multi) == 1 and multi[0]["severity"] == "critical"
    assert set(multi[0]["evidence"]["rules"]) >= {"RULE_NETWORK_THREAT", "RULE_BRUTE_FORCE", "RULE_CREDENTIAL_STUFFING"}


@pytest.mark.skipif(MLAnomalyDetector is None, reason="numpy / scikit-learn not installed")
def test_live_isolation_forest_flags_unusual_behaviour(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "ml_min_events", 40)
    db = database.SessionLocal()
    try:
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        for day in range(14):  # two weeks of a normal day shift from the office PC
            for hour in (9, 11, 14, 16):
                log_security_event(db, event_type="LOGIN_SUCCESS", ip_address="10.0.0.21", user_agent="OfficePC/1.0",
                                   user_id="alice", username_attempted="alice",
                                   timestamp=start + timedelta(days=day, hours=hour), run_detection=False)
        assert live_scorer.train_now(db) is True

        night = start + timedelta(days=14, hours=3)
        for i in range(20):  # 3 a.m., unknown device and IP, bulk downloads
            log_security_event(db, event_type="VIDEO_DOWNLOAD", ip_address="185.220.101.4", user_agent="curl/8.0",
                               user_id="alice", video_id=f"v{i}", timestamp=night + timedelta(seconds=20 * i))
    finally:
        db.close()
        live_scorer.detector = None
        live_scorer.trained_at = None

    ml = _alerts(client, "ML_ANOMALY")
    assert len(ml) == 1, "grouped into one alert"
    assert ml[0]["user_id"] == "alice" and ml[0]["severity"] in ("high", "critical")
    assert ml[0]["evidence"]["occurrences"] >= 2


def test_ml_status_endpoint(client: TestClient):
    status = client.get("/api/v1/ml/status", headers=ADMIN).json()
    assert {"available", "enabled", "trained", "min_events"} <= status.keys()
