import base64
import logging
import os
import threading
import time
from typing import Any, Dict, List

import cv2
import numpy as np

from ai_engine.inference.fall_detector import SmartFallDetector
from ai_engine.inference.incident_detector import IncidentDetector
from ai_engine.inference.scene_evidence import describe_scene
from ai_engine.inference.severity_scorer import score_severity
from ai_engine.inference.theft_detector import SmartTheftDetector
from ai_engine.models.person_pose import PersonPoseDetector, draw_people
from ai_engine.models.violence_classifier import N_FRAMES, ViolenceClassifier
from ai_engine.models.yolo_detector import YOLODetector
from ai_engine.utils.frame_validator import FrameValidator

logger = logging.getLogger(__name__)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINDOW_SECONDS = 5.0     # the model is most accurate on 5 s windows (92% vs 89% at 2 s on RWF-2000)
MAX_VIDEO_SECONDS = 600
# Other COCO classes only add clutter (a lift door is often labelled "refrigerator")
RELEVANT_OBJECTS = {"backpack", "handbag", "suitcase", "laptop", "cell phone", "knife", "baseball bat"}
REVIEW_MARGIN = 0.2      # scores this close below the threshold are marked "needs review"


class ModelUnavailable(RuntimeError):
    """The violence model is not loaded, so no verdict can be given."""


class CCTVThreatEngine:
    """
    The video transformer alone decides whether a clip is violent.
    YOLO-pose adds who and where (people, skeletons, key frame) and feeds the fall detector.
    Every public method takes the lock: Flask is threaded and the models and trackers are shared.
    """

    def __init__(self, violence_weights: str = None, yolo_model_path: str = "yolov8n.pt", pose_model_path: str = "yolov8n-pose.pt"):
        self.lock = threading.RLock()
        self.frame_count = 0
        self.validator = FrameValidator()
        self.violence_model = self._load("violence model", lambda: ViolenceClassifier(violence_weights or os.path.join(ROOT, "violence_mvit.pth")))
        self.pose_model = self._load("YOLO-pose", lambda: PersonPoseDetector(pose_model_path))
        self.yolo = self._load("YOLO objects", lambda: YOLODetector(yolo_model_path))
        # state for the live view only; clips always get fresh detectors
        self.incident_detector = IncidentDetector(camera_id="cam_main")
        self.fall_detector = SmartFallDetector(camera_id="cam_main")
        self.theft_detector = SmartTheftDetector(camera_id="cam_main")

    @staticmethod
    def _load(name, make):
        try:
            model = make()
            logger.info("[+] %s ready", name)
            return model
        except Exception as e:
            logger.error("[!] %s failed to load: %s", name, e)
            return None

    def reset(self):
        with self.lock:
            self.incident_detector.reset()
            self.fall_detector.reset()
            self.theft_detector.reset()
            self.frame_count = 0

    # ---- clips ---------------------------------------------------------------------

    def analyze_sequence(self, frames: List[np.ndarray], threshold: float = 0.5, return_annotated: bool = True, score: float = None) -> Dict[str, Any]:
        """RGB frames spanning a few seconds -> verdict, key frame and the people involved."""
        t0 = time.time()
        if self.violence_model is None:
            raise ModelUnavailable("The violence model (violence_mvit.pth) is not loaded.")
        frames = [f for f in frames if self.validator.validate_frame(f)[0]]
        if not frames:
            raise ValueError("Every frame is black or unreadable, so there is nothing to analyse.")

        with self.lock:
            if score is None:
                score = self.violence_model.predict(frames)
            people = self.pose_model.detect(frames) if self.pose_model else [[] for _ in frames]
            scene = describe_scene(people)
            key = scene["keyFrame"]
            objects = self._objects(frames[key], people[key])

        violent = score >= threshold
        level = "threat" if violent else "review" if score >= threshold - REVIEW_MARGIN else "clear"
        incidents = []
        if violent:
            incidents.append({
                "type": "violence_detected",
                "severity": "Critical" if score >= 0.9 else "High" if score >= 0.7 else "Medium",
                "severityScore": round(score * 100),
                "confidence": round(score, 4),
                "source": "model",
                "description": self._describe(scene),
                "bbox": self._union([people[key][i]["bbox"] for i in scene["involved"]]),
            })
        fall = self._find_fall(frames, people)
        if fall:
            incidents.append(fall)
            level = "threat"

        now = time.time()
        for inc in incidents:
            inc.update(camera_id="cam_main", timestamp=now)
        top = max(incidents, key=lambda i: i["severityScore"], default=None)
        annotated = None
        if return_annotated:
            img = frames[key].copy()
            draw_people(img, people[key], set(scene["involved"]) if violent else set())
            self._draw_objects(img, objects)
            annotated = self._to_data_url(img)
        return {
            "status": "success",
            "isThreat": bool(incidents),
            "level": level,
            "label": "THREAT DETECTED" if incidents else "NEEDS REVIEW" if level == "review" else "NORMAL / SECURE",
            "threatType": top["description"] if top else "Close to the alarm threshold. Worth a look by an operator." if level == "review" else "No violence detected",
            "rawScore": round(score, 4),
            "confidence": round(score if violent else 1 - score, 4),
            "threshold": threshold,
            "severity": top["severity"] if top else "Low",
            "maxSeverityScore": top["severityScore"] if top else 0,
            "incidents": incidents,
            "incidentsCount": len(incidents),
            "evidence": {**{k: scene[k] for k in ("keyFrame", "peopleMax", "closeContactFrames", "peakArmMotion")}, "peopleInvolved": len(scene["involved"]) if violent else 0},
            "objects": objects,
            "poses": people[key],
            "annotatedFrame": annotated,
            "framesProcessed": len(frames),
            "processingTimeMs": round((time.time() - t0) * 1000),
        }

    def analyze_video(self, path: str, threshold: float = 0.5) -> Dict[str, Any]:
        """Slides a 5 s window over a whole recording, then examines the most suspicious one in detail."""
        t0 = time.time()
        if self.violence_model is None:
            raise ModelUnavailable("The violence model (violence_mvit.pth) is not loaded.")
        thumbs, times, duration, truncated = self._read_thumbs(path)
        if not thumbs:
            raise ValueError("This video could not be read. Try an MP4 (H.264) file.")

        starts = list(range(0, max(1, len(thumbs) - N_FRAMES + 1), N_FRAMES // 2))
        if len(thumbs) > N_FRAMES and starts[-1] + N_FRAMES < len(thumbs):
            starts.append(len(thumbs) - N_FRAMES)
        clips = np.stack([self.violence_model.sample(thumbs[s:s + N_FRAMES]) for s in starts])
        with self.lock:
            scores = self.violence_model.score_clips(clips)
        windows = [{"start": round(times[s], 2), "end": round(times[min(s + N_FRAMES, len(times)) - 1], 2), "score": round(p, 4)} for s, p in zip(starts, scores)]

        peak = int(np.argmax(scores))
        frames = self._read_window(path, windows[peak]["start"], windows[peak]["end"])
        result = self.analyze_sequence(frames or thumbs[starts[peak]:starts[peak] + N_FRAMES], threshold, score=scores[peak])
        segments = []
        for w in windows:
            if w["score"] < threshold:
                continue
            if segments and w["start"] <= segments[-1]["end"]:
                segments[-1].update(end=w["end"], score=max(segments[-1]["score"], w["score"]))
            else:
                segments.append(dict(w))
        result.update(
            timeline=windows, segments=segments, peakWindow=windows[peak], durationSeconds=round(duration, 2), truncated=truncated,
            framesProcessed=len(thumbs), processingTimeMs=round((time.time() - t0) * 1000),
        )
        return result

    @staticmethod
    def _iter_frames(path):
        """Yields (seconds, read function). Uses container timestamps because browser WebM files report a wrong fps."""
        cap = cv2.VideoCapture(path)
        fps = cap.get(cv2.CAP_PROP_FPS)
        fps = fps if 1 <= fps <= 240 else 30.0
        i, last = 0, -1.0
        try:
            while cap.grab():
                t = cap.get(cv2.CAP_PROP_POS_MSEC) / 1000
                if t <= last:
                    t = i / fps if i / fps > last else last + 1 / fps
                yield t, cap.retrieve
                i, last = i + 1, t
        finally:
            cap.release()

    def _read_thumbs(self, path):
        cap = cv2.VideoCapture(path)
        fps, count = cap.get(cv2.CAP_PROP_FPS), cap.get(cv2.CAP_PROP_FRAME_COUNT)
        cap.release()
        length = count / fps if fps and 1 <= fps <= 240 and count > 0 else None
        step = min(WINDOW_SECONDS / (N_FRAMES - 1), length / N_FRAMES) if length else WINDOW_SECONDS / (N_FRAMES - 1)
        thumbs, times, due, t = [], [], 0.0, 0.0
        for t, retrieve in self._iter_frames(path):
            if t > MAX_VIDEO_SECONDS:
                return thumbs, times, length or t, True
            if t + 1e-6 >= due:
                ok, f = retrieve()
                if ok:
                    thumbs.append(cv2.cvtColor(cv2.resize(f, (224, 224), interpolation=cv2.INTER_AREA), cv2.COLOR_BGR2RGB))
                    times.append(t)
                due = max(due + step, t)
        return thumbs, times, length or t, False

    def _read_window(self, path, start, end):
        targets, out = list(np.linspace(start, end, N_FRAMES)), []
        for t, retrieve in self._iter_frames(path):
            if not targets:
                break
            if t + 1e-6 >= targets[0]:
                ok, f = retrieve()
                if ok:
                    h, w = f.shape[:2]
                    k = min(1.0, 640 / max(h, w))
                    out.append(cv2.cvtColor(cv2.resize(f, (round(w * k), round(h * k)), interpolation=cv2.INTER_AREA), cv2.COLOR_BGR2RGB))
                targets.pop(0)
        return out

    # ---- live view -----------------------------------------------------------------

    def analyze_frame(self, frame: np.ndarray, return_annotated: bool = True, conf_threshold: float = 0.35) -> Dict[str, Any]:
        """One live frame: people, objects, falls and thefts. Violence needs several seconds, so it is not judged here."""
        t0 = time.time()
        ok, msg, _ = self.validator.validate_frame(frame)
        people, objects, incidents, annotated = [], [], [], None
        if ok:
            with self.lock:
                self.frame_count += 1
                n, now = self.frame_count, time.time()
                people = self.pose_model.detect([frame], conf_threshold)[0] if self.pose_model else []
                objects = self._objects(frame, people, conf_threshold)
                incidents += self.incident_detector.analyze_frame(people, now)
                incidents += self.fall_detector.analyze_fall(detections=objects, frame=frame, frame_number=n, current_time=now)
                incidents += self.theft_detector.analyze_theft(detections=objects, frame=frame, frame_number=n, current_time=now)
            for inc in incidents:
                scored = score_severity(inc, {"num_actors": len(people)})
                inc.update(severityScore=scored["score"], severity=scored["label"].capitalize(), source="rule")
            if return_annotated:
                img = frame.copy()
                draw_people(img, people)
                self._draw_objects(img, objects)
                annotated = self._to_data_url(img)
        return {
            "status": "success" if ok else "warning",
            **({} if ok else {"message": msg}),
            "frameNumber": self.frame_count,
            "objects": objects,
            "objectsCount": len(objects),
            "poses": people,
            "posesCount": len(people),
            "incidents": incidents,
            "hasIncident": bool(incidents),
            "annotatedFrame": annotated,
            "processingTimeMs": round((time.time() - t0) * 1000),
        }

    # ---- helpers -------------------------------------------------------------------

    def _objects(self, frame, people, conf=0.35):
        """People come from YOLO-pose; YOLOv8n adds everything else."""
        found = [{"bbox": p["bbox"], "conf": p["conf"], "class": 0, "class_name": "person"} for p in people]
        if self.yolo:
            others = self.yolo.predict(np.ascontiguousarray(frame[:, :, ::-1]), conf=conf)
            found += [d for d in others if d["class_name"] in RELEVANT_OBJECTS or (d["class_name"] == "person" and not self.pose_model)]
        return found

    @staticmethod
    def _find_fall(frames, people):
        detector = SmartFallDetector(camera_id="cam_main")
        for i, (frame, group) in enumerate(zip(frames, people)):
            dets = [{"bbox": p["bbox"], "conf": p["conf"], "class_name": "person"} for p in group]
            for inc in detector.analyze_fall(detections=dets, frame=frame, frame_number=i, current_time=0):
                return {"type": "fall_detected", "severity": "High", "severityScore": 70, "confidence": inc["confidence"],
                        "source": "rule", "description": "A person dropped quickly and stayed low.", "bbox": inc["bbox"]}
        return None

    @staticmethod
    def _describe(scene):
        n = scene["peopleMax"]
        who = "No person could be outlined clearly" if n == 0 else "1 person visible" if n == 1 else f"{n} people visible"
        return f"Violent movement detected. {who}{', in close contact' if scene['closeContactFrames'] else ''}."

    @staticmethod
    def _union(boxes):
        if not boxes:
            return None
        b = np.array(boxes)
        return [float(v) for v in (*b[:, :2].min(0), *b[:, 2:].max(0))]

    @staticmethod
    def _draw_objects(img, objects):
        for o in objects:
            if o["class_name"] == "person":
                continue
            x1, y1, x2, y2 = (int(v) for v in o["bbox"])
            cv2.rectangle(img, (x1, y1), (x2, y2), (255, 180, 0), 2)
            cv2.putText(img, o["class_name"], (x1 + 2, max(14, y1 - 5)), cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 180, 0), 1, cv2.LINE_AA)

    @staticmethod
    def _to_data_url(rgb):
        ok, buf = cv2.imencode(".jpg", cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR), [cv2.IMWRITE_JPEG_QUALITY, 85])
        return "data:image/jpeg;base64," + base64.b64encode(buf).decode() if ok else None
