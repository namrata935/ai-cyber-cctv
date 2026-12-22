import os
import sys
import io
import time
import base64
import logging
from typing import List, Dict, Any

# Setup environment for Keras & Ultralytics
os.environ.setdefault("KERAS_BACKEND", "tensorflow")
os.environ.setdefault("KERAS_HOME", "/tmp/.keras")
os.environ.setdefault("YOLO_CONFIG_DIR", "/tmp/.ultralytics")
os.environ.setdefault("MPLCONFIGDIR", "/tmp")

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from PIL import Image
import numpy as np
import cv2

import vms_db
from ai_engine.cctv_ai_pipeline import CCTVThreatEngine
from ai_engine.training.evaluate import get_model_performance_metrics

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("model_server")

# Auto-initialize local SQLite database
vms_db.seed_db_if_empty()
logger.info(f"[+] Local SQLite Database active: {vms_db.DB_FILE}")

LOCAL_KERAS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cctvmodel.keras")
DOWNLOADS_KERAS = "/Users/namratasrinivasa/Downloads/cctvmodel.keras"
KERAS_PATH = LOCAL_KERAS if os.path.exists(LOCAL_KERAS) else DOWNLOADS_KERAS

YOLO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yolov8n.pt")

app = Flask(__name__)
CORS(app)

logger.info("[*] Initializing CCTV Multi-Threat Engine...")
engine = CCTVThreatEngine(
    keras_model_path=KERAS_PATH if os.path.exists(KERAS_PATH) else None,
    yolo_model_path=YOLO_PATH if os.path.exists(YOLO_PATH) else "yolov8n.pt"
)
logger.info("[+] CCTV Multi-Threat Engine online!")


def decode_base64_to_cv2(b64_str: str) -> np.ndarray:
    """Decodes a base64 image string into an RGB numpy array."""
    if "," in b64_str:
        b64_str = b64_str.split(",", 1)[1]
    img_bytes = base64.b64decode(b64_str)
    pil_img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    return np.array(pil_img, dtype=np.uint8)


@app.route("/health", methods=["GET"])
@app.route("/api/model/status", methods=["GET"])
@app.route("/api/ai/status", methods=["GET"])
def model_status():
    return jsonify({
        "status": "online",
        "ready": True,
        "models": {
            "yolo": {
                "name": "YOLOv8n",
                "ready": engine.yolo is not None,
                "classes": "COCO (persons, bags, laptops, phones)",
                "device": getattr(engine.yolo, "device", "cpu") if engine.yolo else "unavailable"
            },
            "pose": {
                "name": "MediaPipe Pose",
                "ready": engine.pose_estimator is not None,
                "landmarks": 33
            },
            "kerasLstm": {
                "name": "cctvmodel.keras",
                "path": KERAS_PATH,
                "ready": engine.keras_model is not None,
                "architecture": "MobileNetV2 + TimeDistributed + LSTM Sequence Classifier"
            },
            "incidentEngine": {
                "ready": True,
                "capabilities": [
                    "Fall Detection (Trajectory + Horizontal Posture + Lack of Motion)",
                    "Theft Detection (Valuable Objects + Ownership Association + Removal)",
                    "Physical Attack & Strike Detection (Wrist velocity vectors)",
                    "Proximity Violence & Altercations",
                    "Restricted Perimeter Intrusion & Tripwire Line Crossing"
                ]
            }
        },
        "metrics": get_model_performance_metrics(),
        "modelName": "CCTV Threat Multi-Model Suite (YOLOv8 + MediaPipe + cctvmodel.keras)",
        "targetFps": 15
    })


CYBER_API_URL = os.environ.get("CYBER_API_URL", "http://localhost:8001/api/v1")
CYBER_ADMIN_KEY = os.environ.get("CYBER_ADMIN_API_KEY", "dev-admin-key")


def forward_to_cyber(camera_id: str, event_type: str, severity: str, score: float,
                     description: str, incident_ref: str) -> None:
    """Send an AI detection to the cyber-analytics service so it can be correlated with
    logins, badge swipes and camera health. Best effort: never blocks or fails detection."""
    import json
    import threading
    import urllib.request

    sev = str(severity).lower()
    payload = {
        "camera_id": camera_id,
        "event_type": str(event_type).lower().replace(" ", "_"),
        "severity": sev if sev in ("low", "medium", "high", "critical") else "medium",
        "score": max(0.0, min(float(score), 1.0)),
        "description": description,
        "incident_ref": incident_ref,
    }

    def _post():
        try:
            req = urllib.request.Request(
                f"{CYBER_API_URL}/physical-events", data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", "X-Admin-Key": CYBER_ADMIN_KEY}, method="POST")
            urllib.request.urlopen(req, timeout=2).read()
        except Exception as exc:  # cyber service offline is fine
            logger.debug("cyber forward skipped: %s", exc)

    threading.Thread(target=_post, daemon=True).start()


CYBER_INGEST_KEY = os.environ.get("CYBER_INGEST_API_KEY", "dev-ingest-key")
_LOOPBACK = {"127.0.0.1", "::1"}


def _client_ip() -> str:
    """The end user's IP. The Vite dev proxy runs on this machine and adds
    X-Forwarded-For, so trust that header only when the direct peer is loopback."""
    peer = request.remote_addr or "unknown"
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded and peer in _LOOPBACK:
        return forwarded.split(",")[0].strip()
    return peer


def report_security_event(event_type: str, *, success: bool, username_attempted: str | None = None,
                          user_id: str | None = None, metadata: Dict[str, Any] | None = None) -> None:
    """Send a real platform event (login, logout...) to the cyber-analytics service so its
    detection rules run on genuine activity. Best effort: never blocks or fails the request."""
    import json
    import threading
    import urllib.request

    payload = {
        "event_type": event_type,
        "success": success,
        "username_attempted": (username_attempted or "")[:128] or None,
        "user_id": user_id,
        "ip_address": _client_ip(),
        "user_agent": request.headers.get("User-Agent", "")[:512],
        "metadata": {"source": "vms-auth", **(metadata or {})},
    }

    def _post():
        try:
            req = urllib.request.Request(
                f"{CYBER_API_URL}/security-events", data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", "X-Ingest-Key": CYBER_INGEST_KEY},
                method="POST")
            urllib.request.urlopen(req, timeout=2).read()
        except Exception as exc:  # cyber service offline is fine
            logger.debug("security event forward skipped: %s", exc)

    threading.Thread(target=_post, daemon=True).start()


_BLOCK_CACHE: Dict[str, tuple] = {}
_BLOCK_CACHE_SECONDS = 15


def is_ip_blocked(ip: str) -> bool:
    """Ask the cyber backend whether this address is on the response blocklist.
    Cached briefly; fails open so an offline backend never locks everyone out."""
    import json
    import urllib.parse
    import urllib.request

    now = time.time()
    cached = _BLOCK_CACHE.get(ip)
    if cached and now - cached[1] < _BLOCK_CACHE_SECONDS:
        return cached[0]
    blocked = False
    try:
        req = urllib.request.Request(f"{CYBER_API_URL}/response/blocked?ip={urllib.parse.quote(ip)}",
                                     headers={"X-Ingest-Key": CYBER_INGEST_KEY})
        with urllib.request.urlopen(req, timeout=1.5) as res:
            blocked = bool(json.loads(res.read()).get("blocked"))
    except Exception as exc:  # cyber service offline: allow
        logger.debug("blocklist check skipped: %s", exc)
    _BLOCK_CACHE[ip] = (blocked, now)
    if len(_BLOCK_CACHE) > 5000:
        _BLOCK_CACHE.clear()
    return blocked


@app.route("/api/model/metrics", methods=["GET"])
def model_metrics():
    """Returns validation metrics computed from ai_engine.training.evaluate."""
    return jsonify(get_model_performance_metrics())


# --- Local SQLite Database Endpoints ---

@app.route("/api/db/summary", methods=["GET"])
def get_db_summary():
    """Returns statistics and size of the local SQLite .db file."""
    return jsonify(vms_db.get_db_summary())


@app.route("/api/db/incidents", methods=["GET", "POST"])
def db_incidents_endpoint():
    """Query all incidents from the local .db or insert a new incident."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        inserted = vms_db.insert_incident(data)
        return jsonify({"status": "success", "incident": inserted})
    return jsonify(vms_db.get_all_incidents())


@app.route("/api/db/evidence", methods=["GET", "POST"])
def db_evidence_endpoint():
    """Query all evidence vault records from the local .db or insert new artifact."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        inserted = vms_db.insert_evidence(data)
        return jsonify({"status": "success", "evidence": inserted})
    return jsonify(vms_db.get_all_evidence())


@app.route("/api/db/download", methods=["GET"])
def download_db_file():
    """Allows downloading the local SQLite .db file directly."""
    if os.path.exists(vms_db.DB_FILE):
        return send_file(vms_db.DB_FILE, as_attachment=True, download_name="vms_security.db")
    return jsonify({"error": "Database file not found"}), 404


# --- Authentication (users live in the same vms_security.db) ---

def _bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    return header[7:].strip() if header.lower().startswith("bearer ") else None


@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = request.get_json(silent=True) or {}
    try:
        user = vms_db.create_user(data.get("username", ""), data.get("email", ""),
                                  data.get("fullName", ""), data.get("password", ""))
        session = vms_db.login(user["username"], data.get("password", ""))
        report_security_event("LOGIN_SUCCESS", success=True, username_attempted=user["username"],
                              user_id=user["username"], metadata={"via": "register", "role": user["role"]})
        return jsonify({"status": "success", **session}), 201
    except vms_db.AuthError as e:
        return jsonify({"status": "error", "message": e.message}), e.status


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    attempted = str(data.get("username", "") or "").strip()
    if is_ip_blocked(_client_ip()):
        report_security_event("LOGIN_FAILED", success=False, username_attempted=attempted,
                              metadata={"reason": "blocked_ip"})
        return jsonify({"status": "error",
                        "message": "Sign-in from your network address is temporarily blocked by security policy."}), 403
    try:
        session = vms_db.login(attempted, data.get("password", ""))
        user = session["user"]
        report_security_event("LOGIN_SUCCESS", success=True, username_attempted=attempted,
                              user_id=user["username"], metadata={"role": user["role"]})
        return jsonify({"status": "success", **session})
    except vms_db.AuthError as e:
        reason = "account_locked" if e.status == 429 else "invalid_credentials"
        report_security_event("LOGIN_FAILED", success=False, username_attempted=attempted,
                              metadata={"reason": reason})
        return jsonify({"status": "error", "message": e.message}), e.status


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    user = vms_db.get_user_for_token(_bearer_token())
    if not user:
        return jsonify({"status": "error", "message": "Not signed in."}), 401
    return jsonify({"status": "success", "user": user})


@app.route("/api/auth/admin/lock", methods=["POST"])
def auth_admin_lock():
    """Security response: the cyber backend locks an account (shared ingest key)."""
    import hmac as _hmac

    key = request.headers.get("X-Ingest-Key", "")
    if not key or not _hmac.compare_digest(key, CYBER_INGEST_KEY):
        return jsonify({"status": "error", "message": "Forbidden"}), 403
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "") or "").strip()
    minutes = int(data.get("minutes") or 30)
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    if not vms_db.lock_user(username, minutes):
        return jsonify({"status": "error", "message": "No such user"}), 404
    logger.warning("Account %s locked for %s min by security response (%s)", username, minutes, data.get("reason"))
    return jsonify({"status": "success", "username": username, "minutes": minutes})


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    token = _bearer_token()
    user = vms_db.get_user_for_token(token)
    vms_db.logout(token)
    if user:
        report_security_event("LOGOUT", success=True, username_attempted=user["username"],
                              user_id=user["username"])
    return jsonify({"status": "success"})


@app.route("/api/model/predict", methods=["POST"])
def predict():
    """
    Standard sequence prediction endpoint (supports 15-frame sequence from webcam or video).
    Enriched with full incident detection, YOLO detections, pose estimation, and annotated visualization.
    """
    data = request.get_json(silent=True) or {}
    raw_frames = data.get("frames", [])
    threshold = float(data.get("threshold", 0.5))

    if not raw_frames:
        return jsonify({"status": "error", "message": "No 'frames' provided in request"}), 400

    try:
        cv2_frames = [decode_base64_to_cv2(f) for f in raw_frames]
        result = engine.analyze_sequence(cv2_frames, threshold=threshold, return_annotated=True)

        keras_res = result.get("kerasResult") or {}
        raw_score = keras_res.get("rawScore", 0.0)
        confidence = keras_res.get("confidence", 0.5)

        # Auto-persist incident and snapshot to local SQLite .db if threat detected
        if result.get("isThreat") or result.get("incidents"):
            inc_id = f"INC-{int(time.time())}"
            annotated_b64 = result.get("annotatedFrame")
            first_inc = result["incidents"][0] if result.get("incidents") else {}
            
            vms_db.insert_incident({
                "id": inc_id,
                "type": first_inc.get("type", result.get("threatType", "Physical Violence")),
                "kind": "Physical",
                "source": "CAM-014 Lobby",
                "severity": result.get("severity", "High"),
                "risk": int(result.get("maxSeverityScore", 85)),
                "status": "Open",
                "description": result.get("threatType", "Automated threat detected"),
                "evidenceRef": f"EV-{int(time.time() * 1000) % 100000}"
            })
            forward_to_cyber(
                (request.get_json(silent=True) or {}).get("cameraId", "CAM-014"),
                first_inc.get("type", result.get("threatType", "violence")),
                result.get("severity", "High"),
                float(result.get("maxSeverityScore", 85)) / 100.0,
                result.get("threatType", "Automated threat detected"), inc_id)

            if annotated_b64:
                vms_db.insert_evidence({
                    "id": f"EV-{int(time.time() * 1000) % 100000}",
                    "incident": inc_id,
                    "file": f"violence_seq_{inc_id.lower()}.jpg",
                    "kind": "Snapshot",
                    "snapshotData": annotated_b64,
                    "tags": ["AI Detection", "Violence Altercation", "SQLite Archive"]
                })

        # Merge backwards-compatible fields with new multi-modal fields

        # Merge backwards-compatible fields with new multi-modal fields
        return jsonify({
            "status": "success",
            "isThreat": result["isThreat"],
            "label": result["label"],
            "threatType": result["threatType"],
            "confidence": confidence,
            "rawScore": raw_score,
            "threshold": threshold,
            "severity": result.get("severity", "Low"),
            "maxSeverityScore": result.get("maxSeverityScore", 0),
            "processingTimeMs": result["processingTimeMs"],
            "framesProcessed": len(raw_frames),
            "sampledFrames": 15,
            "model": "cctvmodel.keras + YOLOv8 + MediaPipe",
            "incidents": result.get("incidents", []),
            "incidentsCount": result.get("incidentsCount", 0),
            "objects": result.get("objects", []),
            "poses": result.get("poses", []),
            "annotatedFrame": result.get("annotatedFrame")
        })
    except Exception as e:
        logger.error(f"Inference error: {e}", exc_info=True)
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/ai/analyze-frame", methods=["POST"])
def analyze_single_frame():
    """
    Real-time single frame analysis endpoint for live webcam feed.
    Returns annotated frame with bounding boxes & skeleton, detected objects, and active alerts.
    """
    data = request.get_json(silent=True) or {}
    frame_b64 = data.get("frame")
    conf_threshold = float(data.get("confThreshold", 0.35))

    if not frame_b64:
        return jsonify({"status": "error", "message": "No 'frame' provided"}), 400

    try:
        cv2_frame = decode_base64_to_cv2(frame_b64)
        result = engine.analyze_frame(cv2_frame, return_annotated=True, conf_threshold=conf_threshold)

        # If live single frame flags violence or high threat, persist to local SQLite .db
        if result.get("hasIncident") and result.get("incidents"):
            violence_inc = next(
                (i for i in result["incidents"] if "violence" in i.get("type", "") or "attack" in i.get("type", "")),
                result["incidents"][0]
            )
            if violence_inc and result.get("annotatedFrame"):
                inc_id = f"INC-{int(time.time())}"
                vms_db.insert_incident({
                    "id": inc_id,
                    "type": violence_inc.get("type", "Live Threat"),
                    "kind": "Physical",
                    "source": "CAM-014 Lobby (Live)",
                    "severity": violence_inc.get("severity", "High"),
                    "risk": int(violence_inc.get("severityScore", 80)),
                    "status": "Open",
                    "description": violence_inc.get("description", "Live single frame incident"),
                    "evidenceRef": f"EV-{int(time.time() * 1000) % 100000}"
                })
                forward_to_cyber(
                    data.get("cameraId", "CAM-014"), violence_inc.get("type", "live_threat"),
                    violence_inc.get("severity", "High"), float(violence_inc.get("severityScore", 80)) / 100.0,
                    violence_inc.get("description", "Live single frame incident"), inc_id)
                vms_db.insert_evidence({
                    "file": f"live_threat_{int(time.time())}.jpg",
                    "incident": inc_id,
                    "kind": "Snapshot",
                    "snapshotData": result.get("annotatedFrame"),
                    "tags": ["Live Detection", "Auto Stored", "SQLite .db"]
                })

        return jsonify(result)
    except Exception as e:
        logger.error(f"Single frame analysis error: {e}", exc_info=True)
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/ai/reset", methods=["POST"])
def reset_engine():
    """Reset tracker and detector states."""
    try:
        engine.incident_detector.reset()
        engine.fall_detector.reset()
        engine.theft_detector.reset()
        engine.tracker = ByteTracker(max_age=20, min_hits=2)
        return jsonify({"status": "success", "message": "AI Engine state reset"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


import socket
import argparse
import subprocess


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Checks if a TCP port is currently open and bound."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        return s.connect_ex((host, port)) == 0


def find_next_available_port(start_port: int, max_trials: int = 20) -> int:
    """Finds the next unallocated port starting from start_port."""
    for p in range(start_port, start_port + max_trials):
        if not is_port_in_use(p):
            return p
    return start_port


def kill_process_on_port(port: int):
    """Attempts to kill existing process occupying the given port."""
    try:
        pids = subprocess.check_output(["lsof", "-ti", f":{port}"], text=True).strip().splitlines()
        for p in pids:
            pid = int(p.strip())
            if pid != os.getpid():
                logger.info(f"[*] Terminating existing process {pid} on port {port}...")
                os.kill(pid, 9)
        time.sleep(0.5)
    except Exception as e:
        logger.debug(f"Could not kill process on port {port}: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CCTV Multi-Detection AI Model Server")
    parser.add_argument("--port", "-p", type=int, default=None, help="Port to run on (or set PORT env var)")
    parser.add_argument("--host", "-H", type=str, default="0.0.0.0", help="Host interface (default: 0.0.0.0)")
    parser.add_argument("--kill", "-k", action="store_true", help="Kill any existing process on target port before starting")
    parser.add_argument("--no-fallback", action="store_true", help="Do not auto-search for next free port if occupied")
    args = parser.parse_args()

    desired_port = args.port or int(os.environ.get("PORT", 5005))

    if args.kill and is_port_in_use(desired_port):
        kill_process_on_port(desired_port)

    active_port = desired_port
    if is_port_in_use(desired_port):
        if args.no_fallback:
            logger.error(f"[-] Port {desired_port} is already in use and fallback is disabled.")
            logger.error(f"    Run 'lsof -ti:{desired_port} | xargs kill -9' to free it, or choose a different port.")
            sys.exit(1)
        else:
            active_port = find_next_available_port(desired_port + 1)
            logger.warning("=" * 60)
            logger.warning(f"⚠️  PORT {desired_port} IS ALREADY IN USE BY ANOTHER PROGRAM!")
            logger.warning(f"👉 Automatically switching to next available port: {active_port}")
            logger.warning(f"💡 Tip: To free port {desired_port}, run:")
            logger.warning(f"      lsof -ti:{desired_port} | xargs kill -9")
            logger.warning("=" * 60)

    logger.info(f"[*] Starting CCTV Multi-Detection AI Server on {args.host}:{active_port}...")
    try:
        app.run(host=args.host, port=active_port, debug=False)
    except OSError as e:
        if "Address already in use" in str(e):
            fallback = find_next_available_port(active_port + 1)
            logger.warning(f"⚠️  Address in use during bind. Retrying on port {fallback}...")
            app.run(host=args.host, port=fallback, debug=False)
        else:
            raise
