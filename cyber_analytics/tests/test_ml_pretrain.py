"""Pretrained anomaly model: synthetic training, evaluation, save/load, live use."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.events import log_security_event
from app.ml.live import MLAnomalyDetector, live_scorer

pytestmark = pytest.mark.skipif(MLAnomalyDetector is None, reason="numpy / scikit-learn not installed")

ADMIN = {"X-Admin-Key": settings.cyber_admin_api_key}
SMALL = {"days": 14, "events_per_day": 60, "attacks": 12, "seed": 7}


@pytest.fixture()
def fresh_scorer():
    saved = dict(vars(live_scorer))
    yield live_scorer
    vars(live_scorer).clear()
    vars(live_scorer).update(saved)


def test_train_and_evaluate_reports_metrics():
    from app.ml import pretrain

    model, report, dataset = pretrain.train_and_evaluate(**SMALL)
    assert model.is_fitted and set(model.baselines) == {"usr_alice", "usr_bob", "usr_charlie", "usr_dave"}
    m = report["metrics"]
    assert report["split"]["test_attacks"] > 0
    assert m["recall"] >= 0.8 and m["false_positive_rate"] <= 0.1
    cm = m["confusion_matrix"]
    assert cm["tp"] + cm["fn"] == report["split"]["test_attacks"]
    # Events are stored the way live ingestion stores them: no raw IPs.
    assert all(len(i.event.ip_address) == 64 for i in dataset)


def test_save_and_load_round_trip(tmp_path, monkeypatch: pytest.MonkeyPatch):
    from app.ml import pretrain

    model, report, dataset = pretrain.train_and_evaluate(**SMALL)
    path = tmp_path / "model.pkl"
    pretrain.save(model, report, [i.event for i in dataset if not i.is_attack], path)
    bundle = pretrain.load(path)
    assert bundle is not None and bundle["model"].is_fitted and bundle["report"]["metrics"] == report["metrics"]

    # A model saved under another HMAC secret is ignored: its hashed IPs would never match.
    monkeypatch.setattr(settings, "cyber_hmac_secret", "another-secret")
    assert pretrain.load(path) is None


def test_live_scorer_uses_pretrained_model(client: TestClient, fresh_scorer, tmp_path, monkeypatch: pytest.MonkeyPatch):
    from app.ml import pretrain

    model, report, dataset = pretrain.train_and_evaluate(**SMALL)
    monkeypatch.setattr(pretrain, "MODEL_PATH", tmp_path / "model.pkl")
    pretrain.save(model, report, [i.event for i in dataset if not i.is_attack], pretrain.MODEL_PATH)

    fresh_scorer.detector = None
    fresh_scorer._pretrain()
    status = client.get("/api/v1/ml/status", headers=ADMIN).json()
    assert status["trained"] and status["state"] == "ready" and status["source"] == "synthetic"
    assert status["evaluation"]["metrics"]["recall"] == report["metrics"]["recall"]

    db = database.SessionLocal()
    try:
        # The night guard's account used at midday from an unknown VPN host: flagged.
        noon = datetime(2026, 12, 2, 12, 30, tzinfo=timezone.utc)
        log_security_event(db, event_type="LOGIN_SUCCESS", ip_address="185.220.101.9", user_agent="Go-http-client/1.1",
                           user_id="usr_charlie", username_attempted="charlie_security", timestamp=noon)
        # A user the model has never seen is not judged until they have some history.
        log_security_event(db, event_type="LOGIN_SUCCESS", ip_address="185.220.101.9", user_agent="Go-http-client/1.1",
                           user_id="newcomer", timestamp=noon)
    finally:
        db.close()

    alerts = client.get("/api/v1/alerts", headers=ADMIN).json()
    ml = [a for a in alerts if a["rule_id"] == "ML_ANOMALY"]
    assert [a["user_id"] for a in ml] == ["usr_charlie"]
    assert any("never-seen" in r for r in ml[0]["evidence"]["reasons"])


def test_unseen_user_scored_once_they_have_history(client: TestClient, fresh_scorer, monkeypatch: pytest.MonkeyPatch):
    from app.ml import pretrain

    model, _, _ = pretrain.train_and_evaluate(**SMALL)
    fresh_scorer.detector = model
    monkeypatch.setattr(settings, "ml_min_user_events", 10)
    db = database.SessionLocal()
    try:
        today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        for d in range(1, 13):  # twelve days of logins from the office PC at 10:00
            log_security_event(db, event_type="LOGIN_SUCCESS", ip_address="10.9.0.5", user_agent="OfficePC/1.0",
                               user_id="priya", timestamp=today - timedelta(days=d, hours=-10), run_detection=False)
        # 03:00 from an unknown machine and address.
        log_security_event(db, event_type="LOGIN_SUCCESS", ip_address="203.0.113.50", user_agent="curl/8.0",
                           user_id="priya", timestamp=today + timedelta(hours=3))
    finally:
        db.close()
    ml = [a for a in client.get("/api/v1/alerts", headers=ADMIN).json() if a["rule_id"] == "ML_ANOMALY"]
    assert [a["user_id"] for a in ml] == ["priya"]
