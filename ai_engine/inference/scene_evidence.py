"""Describes WHO and WHERE in a clip. It never decides WHETHER a clip is violent.

On the 400 held-out RWF-2000 clips, strike/struggle rules built on these skeletons flagged up to
38% of normal clips, and adding them to the video model cut accuracy from 90.5% to 77.5%.
So the numbers here only pick the key frame, highlight the people involved and explain a verdict.
"""
import numpy as np
from scipy.optimize import linear_sum_assignment

from ai_engine.models.person_pose import L_WRIST, MIN_JOINT, R_WRIST


def _center(b):
    return np.array([(b[0] + b[2]) / 2, (b[1] + b[3]) / 2])


def _height(b):
    return max(1.0, b[3] - b[1])


def _match(prev, curr):
    """Pairs each person with themselves in the previous frame. Returns {curr index: prev index}."""
    if not prev or not curr:
        return {}
    cost = np.array([[np.linalg.norm(_center(p["bbox"]) - _center(c["bbox"])) / _height(c["bbox"]) for c in curr] for p in prev])
    return {int(c): int(p) for p, c in zip(*linear_sum_assignment(cost)) if cost[p, c] < 1.0}


def _limb_motion(prev, curr):
    """Fastest wrist movement relative to the body, in body heights per frame step."""
    shift = _center(curr["bbox"]) - _center(prev["bbox"])
    best = 0.0
    for j in (L_WRIST, R_WRIST):
        a, b = prev["keypoints"][j], curr["keypoints"][j]
        if a[2] > MIN_JOINT and b[2] > MIN_JOINT:
            best = max(best, float(np.linalg.norm(np.subtract(b[:2], a[:2]) - shift)) / _height(curr["bbox"]))
    return best


def _gap(a, b):
    """Distance between two boxes in body heights (0 when they touch or overlap)."""
    dx = max(0.0, max(a[0], b[0]) - min(a[2], b[2]))
    dy = max(0.0, max(a[1], b[1]) - min(a[3], b[3]))
    return float(np.hypot(dx, dy)) / ((_height(a) + _height(b)) / 2)


def describe_scene(people_per_frame: list[list[dict]]) -> dict:
    """Returns the key frame, the people involved there, and plain measurements of the clip."""
    if not people_per_frame:
        return {"keyFrame": 0, "involved": [], "peopleMax": 0, "closeContactFrames": 0, "peakArmMotion": 0.0}
    key, best, involved, peak, contact = len(people_per_frame) // 2, -1.0, [], 0.0, 0
    for t, people in enumerate(people_per_frame):
        prev = people_per_frame[t - 1] if t else []
        match = _match(prev, people)
        motion = [_limb_motion(prev[match[i]], p) if i in match else 0.0 for i, p in enumerate(people)]
        peak = max([peak, *motion])
        touching = False
        for i in range(len(people)):
            for j in range(i + 1, len(people)):
                gap = _gap(people[i]["bbox"], people[j]["bbox"])
                if gap < 0.1:
                    touching = True
                score = (motion[i] + motion[j] + 0.05) / (0.25 + gap)
                if score > best:
                    key, best, involved = t, score, [i, j]
        contact += touching
        if not involved and people and max(motion) > best:
            key, best = t, max(motion)
    return {
        "keyFrame": key,
        "involved": involved,
        "peopleMax": max(len(p) for p in people_per_frame),
        "closeContactFrames": contact,
        "peakArmMotion": round(peak, 2),
    }
