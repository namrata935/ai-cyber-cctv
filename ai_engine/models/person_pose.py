"""Multi-person detection + 17-joint skeletons in one pass (YOLOv8n-pose).

Replaces MediaPipe Pose, which tracks a single person and so cannot describe a fight,
and whose `mp.solutions` API no longer exists in current releases.
All frames in this package are RGB; Ultralytics expects BGR, so we convert here.
"""
import cv2
import numpy as np
import torch
from ultralytics import YOLO

# COCO joint indices
L_SHOULDER, R_SHOULDER, L_WRIST, R_WRIST, L_HIP, R_HIP = 5, 6, 9, 10, 11, 12
BONES = [(5, 6), (5, 7), (7, 9), (6, 8), (8, 10), (5, 11), (6, 12), (11, 12), (11, 13), (13, 15), (12, 14), (14, 16)]
MIN_JOINT = 0.35


class PersonPoseDetector:
    def __init__(self, weights: str = "yolov8n-pose.pt", device: str | None = None):
        self.device = device or ("cuda:0" if torch.cuda.is_available() else "cpu")
        self.model = YOLO(weights)

    def detect(self, frames, conf: float = 0.35) -> list[list[dict]]:
        """RGB frames -> for each frame, a list of people {bbox, conf, keypoints, num_keypoints}."""
        if not frames:
            return []
        out = []
        for r in self.model([np.ascontiguousarray(f[:, :, ::-1]) for f in frames], conf=conf, device=self.device, verbose=False):
            people = []
            if r.boxes is not None and len(r.boxes) and r.keypoints is not None and r.keypoints.conf is not None:
                for box, c, xy, kc in zip(r.boxes.xyxy.tolist(), r.boxes.conf.tolist(), r.keypoints.xy.tolist(), r.keypoints.conf.tolist()):
                    people.append({
                        "bbox": [float(v) for v in box],
                        "conf": float(c),
                        "keypoints": [(float(x), float(y), float(k)) for (x, y), k in zip(xy, kc)],
                        "num_keypoints": sum(k > MIN_JOINT for k in kc),
                    })
            out.append(people)
        return out


def draw_people(img: np.ndarray, people: list[dict], highlight: set[int] = frozenset()) -> None:
    """Draws boxes and skeletons in place (RGB). People in `highlight` are drawn in red."""
    for i, p in enumerate(people):
        color = (255, 70, 70) if i in highlight else (0, 230, 130)
        x1, y1, x2, y2 = (int(v) for v in p["bbox"])
        cv2.rectangle(img, (x1, y1), (x2, y2), color, 2)
        kp = p["keypoints"]
        for a, b in BONES:
            if kp[a][2] > MIN_JOINT and kp[b][2] > MIN_JOINT:
                cv2.line(img, (int(kp[a][0]), int(kp[a][1])), (int(kp[b][0]), int(kp[b][1])), (0, 210, 255), 2, cv2.LINE_AA)
        for x, y, c in kp[5:]:
            if c > MIN_JOINT:
                cv2.circle(img, (int(x), int(y)), 3, (255, 255, 255), -1, cv2.LINE_AA)
