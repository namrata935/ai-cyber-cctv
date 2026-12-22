"""Camera monitor: watches every registered camera stream and reports its health.

Runs next to the cameras (it needs network access to them), not in the browser:

    npm run camera:monitor          (uses .venv-model, see requirements-model.txt)

For each camera registered in the cyber-analytics backend it opens the stream with
OpenCV (RTSP, HTTP/MJPEG, a local webcam index such as 0, or a video file), and
reports to POST /api/v1/cameras/{id}/status with the ingest key:

    online    frames are arriving and look normal
    offline   the stream cannot be opened or stopped delivering frames
    tampered  frames arrive but the tamper detector fired (see tamper.py)

Reports are sent immediately on a change and every HEARTBEAT_SECONDS otherwise, so
the backend's stale-camera scanner can tell a dead monitor from a healthy camera.

Environment:
    CYBER_API_URL          default http://127.0.0.1:8001/api/v1
    CYBER_INGEST_API_KEY   default dev-ingest-key
    MONITOR_REFRESH_SECONDS  how often to re-read the camera list (default 20)
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import cv2

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tamper import TamperDetector  # noqa: E402

API = os.environ.get("CYBER_API_URL", "http://127.0.0.1:8001/api/v1").rstrip("/")
INGEST_KEY = os.environ.get("CYBER_INGEST_API_KEY", "dev-ingest-key")
REFRESH_SECONDS = float(os.environ.get("MONITOR_REFRESH_SECONDS", "20"))
HEARTBEAT_SECONDS = 15.0     # keep-alive report while nothing changes
ANALYZE_SECONDS = 1.0        # run the tamper detector this often
OFFLINE_AFTER_SECONDS = 10.0  # no frames for this long = offline
RETRY_SECONDS = 5.0
OPEN_TIMEOUT_MS = 8000

log = logging.getLogger("camera_monitor")


def api(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(
        f"{API}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY},
    )
    with urllib.request.urlopen(req, timeout=5) as res:
        return json.loads(res.read() or b"null")


def open_capture(source: str) -> cv2.VideoCapture:
    src = source.strip()
    if src.isdigit():  # local webcam / capture card
        return cv2.VideoCapture(int(src), cv2.CAP_DSHOW if os.name == "nt" else cv2.CAP_ANY)
    params = [cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, OPEN_TIMEOUT_MS, cv2.CAP_PROP_READ_TIMEOUT_MSEC, OPEN_TIMEOUT_MS]
    return cv2.VideoCapture(src, cv2.CAP_FFMPEG, params)


def is_file_source(source: str) -> bool:
    return not source.strip().isdigit() and "://" not in source and Path(source).exists()


def describe_source(source: str) -> str:
    """Source for logs, without any password in the URL."""
    if "@" in source and "://" in source:
        scheme, rest = source.split("://", 1)
        return f"{scheme}://***@{rest.rsplit('@', 1)[1]}"
    return source


def diagnose_open_failure(source: str) -> str:
    """A helpful reason when a stream cannot be opened."""
    base = f"Cannot open stream {describe_source(source)}"
    if not source.lower().startswith(("http://", "https://")):
        return base
    try:
        with urllib.request.urlopen(urllib.request.Request(source, method="GET"), timeout=4) as res:
            ctype = res.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return f"{base}: HTTP {exc.code}"
    except OSError as exc:
        return f"{base}: host unreachable ({getattr(exc, 'reason', exc)})"
    if "text/html" in ctype:
        return (f"{base}: this URL is a web page, not a video stream. "
                "For phone IP-camera apps use the stream path, e.g. http://<phone-ip>:8080/video")
    return base


class CameraWorker(threading.Thread):
    def __init__(self, camera_id: str, source: str) -> None:
        super().__init__(name=f"cam-{camera_id}", daemon=True)
        self.camera_id, self.source = camera_id, source
        self.stop_event = threading.Event()
        self.detector = TamperDetector()
        self._last_sent: tuple | None = None
        self._last_sent_at = 0.0

    def stop(self) -> None:
        self.stop_event.set()

    def report(self, status: str, *, force: bool = False, **fields) -> None:
        key = (status, fields.get("tamper_type"))
        now = time.monotonic()
        if not force and key == self._last_sent and now - self._last_sent_at < HEARTBEAT_SECONDS:
            return
        try:
            api("POST", f"/cameras/{self.camera_id}/status", {"status": status, **fields})
            if key != self._last_sent:
                log.info("%s -> %s %s", self.camera_id, status, fields.get("reason") or "")
            self._last_sent, self._last_sent_at = key, now
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                log.info("%s was removed from the registry; stopping", self.camera_id)
                self.stop()
            else:
                log.warning("%s: report failed (HTTP %s)", self.camera_id, exc.code)
        except OSError as exc:
            log.warning("%s: cannot reach the cyber backend (%s)", self.camera_id, exc)

    def run(self) -> None:
        down_since: float | None = None
        while not self.stop_event.is_set():
            cap = open_capture(self.source)
            if not cap.isOpened():
                cap.release()
                down_since = down_since or time.monotonic()
                if time.monotonic() - down_since >= OFFLINE_AFTER_SECONDS:
                    self.report("offline", reason=diagnose_open_failure(self.source))
                self.stop_event.wait(RETRY_SECONDS)
                continue
            reason = self._watch(cap)
            cap.release()
            down_since = time.monotonic()
            self.detector.reset()  # the camera may come back pointing elsewhere
            if reason and not self.stop_event.is_set():
                # A live stream that drops is offline right away; give it one quick retry first.
                self.stop_event.wait(2)
                cap2 = open_capture(self.source)
                ok = cap2.isOpened() and cap2.read()[0]
                cap2.release()
                if not ok:
                    self.report("offline", reason=reason)
                    down_since = time.monotonic() - OFFLINE_AFTER_SECONDS

    def _watch(self, cap: cv2.VideoCapture) -> str | None:
        """Read frames until the stream fails. Returns why it stopped."""
        file_mode = is_file_source(self.source)
        fps = cap.get(cv2.CAP_PROP_FPS) or 0
        frame_interval = 1.0 / fps if file_mode and 0 < fps < 120 else 0.0
        last_frame_at = time.monotonic()
        last_analyzed = 0.0
        while not self.stop_event.is_set():
            ok, frame = cap.read()
            now = time.monotonic()
            if not ok or frame is None:
                if file_mode:
                    return "Video source ended"
                if now - last_frame_at >= OFFLINE_AFTER_SECONDS:
                    return f"No frames for {OFFLINE_AFTER_SECONDS:.0f}s"
                time.sleep(0.2)
                continue
            last_frame_at = now
            if now - last_analyzed >= ANALYZE_SECONDS:
                last_analyzed = now
                state = self.detector.update(frame, now)
                h, w = frame.shape[:2]
                info = {"width": int(w), "height": int(h), "fps": round(float(fps), 1) if fps else None}
                if state.tampered:
                    self.report("tampered", tamper_type=state.tamper_type, score=round(state.score, 3),
                                reason=state.reason, **info)
                elif self.detector.ready:
                    self.report("online", **info)
            if frame_interval:
                time.sleep(frame_interval)  # play files at real speed, like a live camera
        return None


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stopping = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stopping.set())

    workers: dict[str, CameraWorker] = {}
    log.info("Camera monitor reporting to %s", API)
    while not stopping.is_set():
        try:
            cameras = {c["camera_id"]: c["stream_url"] for c in api("GET", "/collector/cameras")}
        except urllib.error.HTTPError as exc:
            log.error("Backend refused the camera list (HTTP %s). Is CYBER_INGEST_API_KEY right?", exc.code)
            cameras = None
        except OSError as exc:
            log.warning("Cyber backend unreachable at %s (%s); retrying", API, exc)
            cameras = None
        if cameras is not None:
            for cam_id, worker in list(workers.items()):
                if cameras.get(cam_id) != worker.source or not worker.is_alive():
                    worker.stop()
                    del workers[cam_id]
            for cam_id, source in cameras.items():
                if cam_id not in workers:
                    log.info("Watching %s (%s)", cam_id, describe_source(source))
                    workers[cam_id] = CameraWorker(cam_id, source)
                    workers[cam_id].start()
            if not cameras:
                log.info("No cameras with a stream URL registered yet")
        stopping.wait(REFRESH_SECONDS)
    for worker in workers.values():
        worker.stop()
    log.info("Camera monitor stopped")


if __name__ == "__main__":
    main()
