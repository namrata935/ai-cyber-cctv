"""Tamper detector on synthetic camera frames (run with .venv-model: python -m pytest collectors/tests)."""

import sys
from pathlib import Path

import cv2
import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tamper import TamperConfig, TamperDetector  # noqa: E402

RNG = np.random.default_rng(7)


def scene(seed: int = 1, shape=(480, 640)) -> np.ndarray:
    """A detailed 'room': random rectangles and lines, like edges in a real view."""
    rng = np.random.default_rng(seed)
    img = np.full((*shape, 3), 110, np.uint8)
    for _ in range(40):
        x, y = rng.integers(0, shape[1] - 60), rng.integers(0, shape[0] - 60)
        color = tuple(int(c) for c in rng.integers(20, 235, 3))
        cv2.rectangle(img, (x, y), (x + int(rng.integers(20, 120)), y + int(rng.integers(20, 120))), color, -1)
    for _ in range(25):
        p1 = tuple(int(v) for v in rng.integers(0, 640, 2))
        p2 = tuple(int(v) for v in rng.integers(0, 640, 2))
        cv2.line(img, p1, p2, (240, 240, 240), 2)
    return img


def noisy(img: np.ndarray) -> np.ndarray:
    """Sensor noise: real cameras never send two identical frames."""
    n = RNG.normal(0, 3, img.shape)
    return np.clip(img.astype(np.float32) + n, 0, 255).astype(np.uint8)


def run(det: TamperDetector, frames, start: float = 0.0, step: float = 1.0):
    t, state = start, None
    for f in frames:
        state = det.update(f, t)
        t += step
    return state, t


@pytest.fixture()
def warmed() -> tuple[TamperDetector, float, np.ndarray]:
    det = TamperDetector(TamperConfig())
    base = scene()
    state, t = run(det, [noisy(base) for _ in range(10)])
    assert det.ready and not state.tampered
    return det, t, base


def test_normal_noise_and_lighting_change_are_not_tamper(warmed):
    det, t, base = warmed
    darker = (base * 0.7).astype(np.uint8)  # lights dimmed
    state, _ = run(det, [noisy(darker) for _ in range(20)], start=t)
    assert not state.tampered


def test_person_walking_past_is_not_tamper(warmed):
    det, t, base = warmed
    frames = []
    for i in range(10):
        f = noisy(base)
        cv2.rectangle(f, (50 + 40 * i, 150), (130 + 40 * i, 420), (60, 60, 160), -1)
        frames.append(f)
    state, _ = run(det, frames, start=t)
    assert not state.tampered


@pytest.mark.parametrize(
    "make, kind",
    [
        (lambda b: noisy(np.full_like(b, 8)), "blackout"),
        (lambda b: noisy(np.full_like(b, 250)), "whiteout"),
        (lambda b: noisy(cv2.GaussianBlur(b, (51, 51), 0)), "defocused"),
        (lambda b: noisy(scene(seed=99)), "scene_changed"),
    ],
)
def test_tamper_types_detected_after_persisting(warmed, make, kind):
    det, t, base = warmed
    bad = make(base)
    first = det.update(bad, t)
    assert not first.tampered, "a single frame must not alarm"
    state, t = run(det, [make(base) for _ in range(4)], start=t + 1)
    assert state.tampered and state.tamper_type == kind, (state.tamper_type, state.metrics)
    assert state.reason and 0 < state.score <= 1

    # Back to normal: the alarm clears after clear_seconds.
    state, _ = run(det, [noisy(base) for _ in range(6)], start=t)
    assert not state.tampered


def test_frozen_feed_detected(warmed):
    det, t, base = warmed
    still = noisy(base)
    state, _ = run(det, [still.copy() for _ in range(40)], start=t)
    assert state.tampered and state.tamper_type == "frozen"


def test_warmup_ignores_a_covered_camera():
    det = TamperDetector(TamperConfig())
    state, _ = run(det, [noisy(np.full((480, 640, 3), 5, np.uint8)) for _ in range(10)])
    assert not det.ready and not state.tampered


def test_moved_camera_is_rebaselined_after_staying_still():
    det = TamperDetector(TamperConfig(rebaseline_seconds=20))
    _, t = run(det, [noisy(scene()) for _ in range(10)])
    new_view = scene(seed=42)
    state, t = run(det, [noisy(new_view) for _ in range(6)], start=t)
    assert state.tampered and state.tamper_type == "scene_changed"
    state, _ = run(det, [noisy(new_view) for _ in range(30)], start=t)
    assert not state.tampered
