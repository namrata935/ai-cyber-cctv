"""Restricted-zone and tripwire rules for the live view.

Strike, struggle and pose-based fall rules used to live here. They were removed because they
lowered accuracy (see scene_evidence.py); violence is decided by the video model and falls by
fall_detector.py.
"""
import time
from collections import deque
from typing import Any, Dict, List

import numpy as np

MATCH_RADIUS_NORMAL = 140
TRACK_MAX_AGE = 8
MIN_CONF_POSE = 0.25


class IncidentDetector:
    def __init__(self, camera_id: str = "camera_1", alert_cooldown: float = 2.0):
        self.camera_id = camera_id
        self.alert_cooldown = alert_cooldown
        self.last_alert_time = {}
        self.person_tracks = {}
        self.person_id_counter = 0
        # Empty unless configured, so ordinary walking is never reported as an intrusion.
        self.restricted_zones = []
        self.virtual_lines = []
        self.intrusion_memory = set()

    def analyze_frame(self, people: List[Dict[str, Any]], current_time: float = None) -> List[Dict[str, Any]]:
        if not self.restricted_zones and not self.virtual_lines:
            return []
        current_time = current_time or time.time()
        return self._apply_cooldown(self._detect_intrusion(self._update_person_tracking(people), current_time), current_time)

    def _update_person_tracking(self, poses: List[Dict[str, Any]]):
        for pid in list(self.person_tracks.keys()):
            self.person_tracks[pid]["age"] += 1
            if self.person_tracks[pid]["age"] > TRACK_MAX_AGE:
                del self.person_tracks[pid]

        matched_pids = set()

        for pose in poses:
            if pose.get("conf", 0) < MIN_CONF_POSE:
                continue

            kps = pose.get("keypoints", [])
            bbox = pose.get("bbox")
            if not bbox or len(bbox) != 4:
                continue

            center = self._center(bbox)
            best_pid, best_dist = None, MATCH_RADIUS_NORMAL

            for pid, track in self.person_tracks.items():
                if pid in matched_pids:
                    continue
                d = self._distance(center, track["center"])
                if d < best_dist:
                    best_dist, best_pid = d, pid

            if best_pid is None:
                best_pid = self.person_id_counter
                self.person_id_counter += 1
                self.person_tracks[best_pid] = {
                    "history": deque(maxlen=20),
                    "center": center,
                    "age": 0,
                }

            matched_pids.add(best_pid)
            self.person_tracks[best_pid]["center"] = center
            self.person_tracks[best_pid]["age"] = 0
            self.person_tracks[best_pid]["history"].append({
                "center": center,
                "bbox": bbox,
                "keypoints": kps,
                "timestamp": time.time()
            })

        return [(pid, list(track["history"])) for pid, track in self.person_tracks.items()]

    def _detect_intrusion(self, tracked_people, current_time: float):
        incidents = []
        for pid, history in tracked_people:
            if len(history) < 2:
                continue

            center = history[-1]["center"]
            prev_center = history[-2]["center"]

            for (x1, y1, x2, y2) in self.restricted_zones:
                if x1 <= center[0] <= x2 and y1 <= center[1] <= y2:
                    if pid not in self.intrusion_memory:
                        self.intrusion_memory.add(pid)
                        incidents.append({
                            "type": "intrusion_detected",
                            "severity": "high",
                            "severityScore": 79,
                            "confidence": 0.91,
                            "description": "Unauthorized subject entered restricted perimeter zone.",
                            "camera_id": self.camera_id,
                            "timestamp": current_time,
                            "bbox": [float(v) for v in history[-1]["bbox"]],
                        })

            for line in self.virtual_lines:
                (lx1, _), (lx2, _) = line
                if prev_center[0] < lx1 and center[0] >= lx1:
                    incidents.append({
                        "type": "line_crossing",
                        "severity": "medium",
                        "severityScore": 58,
                        "confidence": 0.84,
                        "description": "Subject crossed virtual security demarcation line.",
                        "camera_id": self.camera_id,
                        "timestamp": current_time,
                        "bbox": [float(v) for v in history[-1]["bbox"]],
                    })
        return incidents

    def _distance(self, p1, p2) -> float:
        return float(np.sqrt((p1[0] - p2[0])**2 + (p1[1] - p2[1])**2))

    def _center(self, bbox: List[float]):
        return ((bbox[0] + bbox[2]) / 2.0, (bbox[1] + bbox[3]) / 2.0)

    def _apply_cooldown(self, incidents: List[Dict[str, Any]], current_time: float):
        out = []
        for inc in incidents:
            t = inc["type"]
            if t not in self.last_alert_time or (current_time - self.last_alert_time[t] > self.alert_cooldown):
                self.last_alert_time[t] = current_time
                out.append(inc)
        return out

    def reset(self):
        self.person_tracks.clear()
        self.last_alert_time.clear()
        self.intrusion_memory.clear()
