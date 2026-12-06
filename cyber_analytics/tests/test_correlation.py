"""Cyber-physical correlation: timeline stories, risk scores, playbooks, insider report."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.correlation.insider import compute_insider_report
from app.correlation.playbooks import evaluate_playbooks
from app.correlation.risk import compute_risk_scores
from app.correlation.timeline import build_stories, collect_entries
from app.models import (
    Base, CameraRegistry, EventType, PhysicalEvent, SecurityEvent, UserAccessProfile,
)

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
ADMIN = {"X-Admin-Key": "dev-admin-key"}


@pytest.fixture()
def db() -> Session:
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    s.add_all([
        CameraRegistry(camera_id="CAM-3", name="Server Door", zone="Server Room", vlan="VLAN-30", restricted=True),
        CameraRegistry(camera_id="CAM-1", name="Lobby", zone="Lobby", vlan="VLAN-10", restricted=False),
        UserAccessProfile(user_id="alice", role="operator", authorized_zones=["Lobby"], shift_start_hour=8, shift_end_hour=18),
        UserAccessProfile(user_id="bob", role="operator", authorized_zones=["Lobby"], shift_start_hour=0, shift_end_hour=24),
    ])
    s.commit()
    yield s
    s.close()


def ev(db, mins, etype, **kw):
    db.add(SecurityEvent(
        timestamp=NOW - timedelta(minutes=mins), event_type=etype.value,
        ip_address=kw.pop("ip", "h-ip"), device_fingerprint="fp", success=kw.pop("success", True), **kw))


def phys(db, mins, cam="CAM-3", zone="Server Room", etype="intrusion", sev="high", score=0.9):
    db.add(PhysicalEvent(timestamp=NOW - timedelta(minutes=mins), camera_id=cam, zone=zone,
                         event_type=etype, severity=sev, score=score))


def test_story_joins_badge_failed_login_and_camera_motion(db):
    ev(db, 10, EventType.LOGIN_FAILED, user_id="alice", success=False)
    ev(db, 8, EventType.BADGE_SWIPE, user_id="alice", camera_id="CAM-3", event_metadata={"zone": "Server Room"})
    phys(db, 6)
    ev(db, 600, EventType.LOGIN_FAILED, user_id="carol", success=False)  # unrelated, hours earlier
    db.commit()
    stories = build_stories(collect_entries(db, NOW - timedelta(hours=24), NOW))
    cross = [s for s in stories if s.cross_domain]
    assert len(cross) == 1 and len(cross[0].entries) == 3
    assert [e.kind for e in cross[0].entries] == ["LOGIN_FAILED", "BADGE_SWIPE", "intrusion"]
    assert len(stories) == 2


def test_gap_splits_stories(db):
    phys(db, 120)
    phys(db, 5)
    db.commit()
    stories = build_stories(collect_entries(db, NOW - timedelta(hours=24), NOW), gap_seconds=600)
    assert len(stories) == 2


def test_correlated_risk_is_higher_than_either_domain_alone(db):
    ev(db, 4, EventType.PERMISSION_DENIED, user_id="alice", camera_id="CAM-3", success=False)
    db.commit()
    cyber_only = compute_risk_scores(db, 24, NOW)["camera"]
    phys(db, 3)
    db.commit()
    both = compute_risk_scores(db, 24, NOW)
    cam_only = next(r for r in cyber_only if r["entity_id"] == "CAM-3")
    cam_both = next(r for r in both["camera"] if r["entity_id"] == "CAM-3")
    assert cam_both["correlated"] and not cam_only["correlated"]
    assert cam_both["score"] > cam_only["score"] * 1.5
    assert any(r["entity_id"] == "Server Room" and r["score"] > 0 for r in both["zone"])
    assert next(r for r in both["camera"] if r["entity_id"] == "CAM-1")["score"] == 0


def test_old_events_decay(db):
    phys(db, 60 * 12)
    db.commit()
    old = next(r for r in compute_risk_scores(db, 24, NOW)["camera"] if r["entity_id"] == "CAM-3")["score"]
    db.add(PhysicalEvent(timestamp=NOW - timedelta(minutes=1), camera_id="CAM-3", zone="Server Room",
                         event_type="intrusion", severity="high", score=0.9))
    db.commit()
    assert next(r for r in compute_risk_scores(db, 24, NOW)["camera"] if r["entity_id"] == "CAM-3")["score"] > old


def test_user_risk_attributed_via_badge_swipe(db):
    ev(db, 5, EventType.BADGE_SWIPE, user_id="bob", camera_id="CAM-3", event_metadata={"zone": "Server Room"})
    phys(db, 4)
    db.commit()
    users = {r["entity_id"]: r for r in compute_risk_scores(db, 24, NOW)["user"]}
    assert users["bob"]["physical_signals"] == 1 and users["bob"]["score"] > 0


def test_playbook_camera_compromise(db):
    ev(db, 600, EventType.LOGIN_SUCCESS, user_id="alice", ip="known-ip")
    ev(db, 10, EventType.CAMERA_OFFLINE, camera_id="CAM-3", success=False)
    ev(db, 8, EventType.DEVICE_JOINED_VLAN, event_metadata={"vlan": "VLAN-30"})
    ev(db, 5, EventType.LOGIN_SUCCESS, user_id="alice", ip="never-seen-ip")
    db.commit()
    hits = evaluate_playbooks(db, now=NOW, window_seconds=900)
    assert [h["playbook_id"] for h in hits] == ["PB_CAMERA_COMPROMISE"]
    assert hits[0]["camera_id"] == "CAM-3" and hits[0]["severity"] == "critical"


def test_playbook_camera_compromise_needs_all_conditions(db):
    ev(db, 10, EventType.CAMERA_OFFLINE, camera_id="CAM-3", success=False)
    ev(db, 8, EventType.DEVICE_JOINED_VLAN, event_metadata={"vlan": "VLAN-30"})
    db.commit()  # no new-IP login
    assert evaluate_playbooks(db, now=NOW) == []


def test_playbook_known_ip_login_is_not_new(db):
    ev(db, 600, EventType.LOGIN_SUCCESS, user_id="alice", ip="same-ip")
    ev(db, 10, EventType.CAMERA_OFFLINE, camera_id="CAM-3", success=False)
    ev(db, 8, EventType.DEVICE_JOINED_VLAN, event_metadata={"vlan": "VLAN-30"})
    ev(db, 5, EventType.LOGIN_SUCCESS, user_id="alice", ip="same-ip")
    db.commit()
    assert evaluate_playbooks(db, now=NOW) == []


def test_playbook_credential_misuse_on_site(db):
    ev(db, 9, EventType.LOGIN_FAILED, user_id="bob", success=False)
    ev(db, 7, EventType.BADGE_SWIPE, user_id="bob", camera_id="CAM-3", event_metadata={"zone": "Server Room"})
    phys(db, 5)
    db.commit()
    ids = {h["playbook_id"] for h in evaluate_playbooks(db, now=NOW)}
    assert "PB_CREDENTIAL_MISUSE_ON_SITE" in ids
    assert "PB_UNBADGED_ENTRY" not in ids  # badge swipe preceded the intrusion


def test_playbook_unbadged_entry(db):
    phys(db, 5)
    db.commit()
    hits = evaluate_playbooks(db, now=NOW)
    assert [h["playbook_id"] for h in hits] == ["PB_UNBADGED_ENTRY"]


def test_playbook_persist_dedupes(db):
    phys(db, 5)
    db.commit()
    first = evaluate_playbooks(db, now=NOW, persist=True)
    second = evaluate_playbooks(db, now=NOW, persist=True)
    assert first[0]["alert_created"] is True and second[0]["alert_created"] is False


def test_insider_flags_out_of_scope_downloads(db):
    for i in range(4):
        ev(db, 30 + i, EventType.VIDEO_DOWNLOAD, user_id="alice", camera_id="CAM-3", video_id=f"v{i}")
    ev(db, 20, EventType.VIDEO_VIEW, user_id="alice", camera_id="CAM-1", video_id="ok")
    ev(db, 20, EventType.VIDEO_VIEW, user_id="bob", camera_id="CAM-1", video_id="ok2")
    db.commit()
    report = {r["user_id"]: r for r in compute_insider_report(db, 7, NOW)}
    assert report["alice"]["out_of_scope_downloads"] == 4
    assert report["alice"]["score"] > report["bob"]["score"] == 0
    assert {a["camera_id"] for a in report["alice"]["flagged_accesses"]} == {"CAM-3"}
    assert any(h["playbook_id"] == "PB_INSIDER_EXFILTRATION" for h in evaluate_playbooks(db, now=NOW, window_seconds=3600))


def test_insider_off_shift(db):
    # alice's shift is 08-18 UTC; NOW is 12:00 so shift an access to 03:00
    db.add(SecurityEvent(timestamp=NOW.replace(hour=3), event_type="VIDEO_VIEW", user_id="alice", camera_id="CAM-1",
                         ip_address="x", device_fingerprint="fp", success=True))
    db.commit()
    r = compute_insider_report(db, 7, NOW)[0]
    assert r["off_shift_accesses"] == 1


def test_api_ingest_and_endpoints(client):
    h = {"X-Admin-Key": "dev-admin-key"}
    assert client.get("/api/v1/risk/scores").status_code == 403
    r = client.post("/api/v1/physical-events", headers=h, json={
        "camera_id": "CAM-014", "event_type": "Violence", "severity": "high", "score": 0.88, "zone": "Lobby"})
    assert r.status_code == 201 and r.json()["zone"] == "Lobby"
    assert client.get("/api/v1/physical-events", headers=h).json()[0]["event_type"] == "violence"
    tl = client.get("/api/v1/correlation/timeline", headers=h).json()
    assert tl["story_count"] >= 1
    assert "camera" in client.get("/api/v1/risk/scores", headers=h).json()
    assert len(client.get("/api/v1/playbooks", headers=h).json()["playbooks"]) == 4
    assert "users" in client.get("/api/v1/insider/users", headers=h).json()
    assert client.post("/api/v1/physical-events", headers=h, json={"camera_id": "x", "event_type": "a", "score": 3}).status_code == 422
