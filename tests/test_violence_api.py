"""AI detection endpoints. Models are stubbed, so these run without weights or a GPU."""
import base64
import io
import os
import sys

import cv2
import numpy as np
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
pytest.importorskip("ultralytics")
from ai_engine import cctv_ai_pipeline as pipe  # noqa: E402
from ai_engine.inference.scene_evidence import describe_scene  # noqa: E402
from ai_engine.models.violence_classifier import ViolenceClassifier  # noqa: E402


class FakeViolence:
    device = "cpu"
    score = 0.1
    sample = staticmethod(ViolenceClassifier.sample)

    def predict(self, frames):
        return self.score

    def score_clips(self, clips, batch=4):
        # bright clips count as violent, so a test video can have a violent part
        return [0.95 if c.mean() > 128 else 0.05 for c in clips]


def person(x, wrist=0.0):
    kp = [(x + 20.0, 100.0, 0.9)] * 17
    kp[9] = kp[10] = (x + 20.0 + wrist, 100.0, 0.9)
    return {"bbox": [x, 50.0, x + 40.0, 250.0], "conf": 0.9, "keypoints": kp, "num_keypoints": 17}


class FakePose:
    def detect(self, frames, conf=0.35):
        return [[person(100, 60 * (i % 2)), person(120)] for i, _ in enumerate(frames)]


@pytest.fixture()
def server(monkeypatch):
    monkeypatch.setattr(pipe, "ViolenceClassifier", lambda *a, **k: FakeViolence())
    monkeypatch.setattr(pipe, "PersonPoseDetector", lambda *a, **k: FakePose())
    monkeypatch.setattr(pipe, "YOLODetector", lambda *a, **k: None)
    sys.modules.pop("model_server", None)
    import vms_db
    monkeypatch.setattr(vms_db, "seed_db_if_empty", lambda *a, **k: None)
    import model_server
    model_server.saved = []
    monkeypatch.setattr(model_server.vms_db, "insert_incident", lambda d: model_server.saved.append(("inc", d)))
    monkeypatch.setattr(model_server.vms_db, "insert_evidence", lambda d: model_server.saved.append(("ev", d)))
    monkeypatch.setattr(model_server, "forward_to_cyber", lambda *a, **k: None)
    return model_server


def frame(value=90):
    img = np.full((240, 320, 3), value, np.uint8)
    return base64.b64encode(cv2.imencode(".jpg", img)[1]).decode()


def post(server, n=16, **kw):
    return server.app.test_client().post("/api/model/predict", json={"frames": [frame()] * n, **kw})


def test_calm_clip_is_clear_and_not_recorded(server):
    r = post(server).json
    assert (r["isThreat"], r["level"], r["incidents"]) == (False, "clear", [])
    assert server.saved == []


def test_close_contact_and_fast_arms_never_raise_an_alarm_alone(server):
    r = post(server).json
    assert r["evidence"]["closeContactFrames"] > 0 and r["evidence"]["peakArmMotion"] > 0.2
    assert not r["isThreat"]


def test_violent_clip_links_incident_and_snapshot(server):
    server.engine.violence_model.score = 0.93
    r = post(server).json
    assert r["isThreat"] and r["severity"] == "Critical" and r["evidence"]["peopleInvolved"] == 2
    (_, inc), (_, ev) = server.saved
    assert inc["id"] == ev["incident"] == r["incidentId"] and inc["evidenceRef"] == ev["id"] == r["evidenceId"]


def test_threshold_and_review_band(server):
    server.engine.violence_model.score = 0.45
    assert post(server).json["level"] == "review"
    assert post(server, threshold=0.4).json["isThreat"]


def test_missing_model_is_an_error_not_a_safe_verdict(server):
    server.engine.violence_model = None
    r = post(server)
    assert r.status_code == 503 and "isThreat" not in r.json


def test_unusable_input_is_rejected(server):
    c = server.app.test_client()
    assert post(server, n=0).status_code == 400
    assert c.post("/api/model/predict", json={"frames": [frame(0)] * 16}).status_code == 400
    assert c.post("/api/model/predict", json={"frames": ["not an image"]}).status_code == 400
    bad = {"video": (io.BytesIO(b"not a video"), "x.mp4")}
    assert c.post("/api/model/analyze-video", data=bad).status_code == 400
    assert c.post("/api/model/analyze-video", data={}).status_code == 400


def test_video_timeline_finds_the_violent_part(server, tmp_path):
    p = str(tmp_path / "v.avi")
    w = cv2.VideoWriter(p, cv2.VideoWriter_fourcc(*"MJPG"), 10, (320, 240))
    for i in range(300):  # 30 s, violent from 15 s to 22 s
        w.write(np.full((240, 320, 3), 220 if 150 <= i < 220 else 60, np.uint8))
    w.release()
    with open(p, "rb") as f:
        r = server.app.test_client().post("/api/model/analyze-video", data={"video": (f, "v.avi")}).json
    assert r["isThreat"] and len(r["segments"]) == 1
    assert 11 < r["segments"][0]["start"] < 17 and 20 < r["segments"][0]["end"] < 26
    assert r["timeline"][0]["start"] < 0.2 and r["timeline"][-1]["end"] > 29


def test_reset_works(server):
    assert server.app.test_client().post("/api/ai/reset").status_code == 200


def test_scene_handles_empty_frames():
    assert describe_scene([[], []])["peopleMax"] == 0
    assert describe_scene([])["involved"] == []
