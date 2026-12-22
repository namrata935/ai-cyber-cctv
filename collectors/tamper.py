"""Video tamper detection for one camera, from the frames alone.

Detects the classic ways a CCTV camera is defeated without cutting its cable:

    blackout       lens covered, sprayed or the image goes black
    whiteout       camera blinded by a torch / laser / IR flood
    defocused      lens smeared, refocused or deliberately blurred
    scene_changed  camera pushed or rotated to look somewhere else
    frozen         the same frame repeats: the feed is stuck or being replayed

A condition must hold for `persist_seconds` before it is reported, so a person
walking past or a brief glitch is not an alarm. The detector learns a baseline of
the normal view (sharpness and a small reference image) during a warm-up period
and adapts it slowly while nothing is wrong, so gradual daylight changes are fine.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import cv2
import numpy as np

_SMALL = (160, 120)


@dataclass
class TamperConfig:
    warmup_frames: int = 5             # analysed frames used to learn the normal view
    persist_seconds: float = 3.0       # a condition must last this long to alarm
    clear_seconds: float = 3.0         # normal this long to clear an alarm
    dark_mean: float = 30.0            # mean brightness (0-255) below this ...
    flat_std: float = 14.0             # ... with this little contrast = blackout
    bright_mean: float = 225.0         # mean brightness above this with flat contrast = whiteout
    blur_ratio: float = 0.25           # sharpness below 25% of the baseline = defocused
    min_baseline_sharpness: float = 25.0  # skip the blur check for scenes with little detail
    scene_correlation: float = 0.45    # structure correlation with the baseline below this = moved
    frozen_seconds: float = 30.0       # identical frames for this long = frozen feed
    frozen_diff: float = 0.05          # mean abs pixel difference treated as "identical"
    rebaseline_seconds: float = 120.0  # a new view that is stable this long becomes the baseline
    adapt_rate: float = 0.02           # how fast the baseline follows slow, normal changes


@dataclass
class TamperState:
    tampered: bool
    tamper_type: str | None = None
    score: float = 0.0
    reason: str | None = None
    metrics: dict = field(default_factory=dict)


def _small_gray(frame: np.ndarray) -> np.ndarray:
    gray = frame if frame.ndim == 2 else cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
    return cv2.resize(gray, _SMALL, interpolation=cv2.INTER_AREA)


def _sharpness(gray_small: np.ndarray) -> float:
    return float(cv2.Laplacian(gray_small, cv2.CV_64F).var())


def _structure(gray_small: np.ndarray) -> np.ndarray:
    """Zero-mean, unit-variance image: comparing these ignores overall brightness."""
    f = cv2.GaussianBlur(gray_small.astype(np.float32), (5, 5), 0)
    f -= f.mean()
    std = f.std()
    return f / std if std > 1e-6 else f


def _correlation(a: np.ndarray, b: np.ndarray) -> float:
    return float((a * b).mean())


class TamperDetector:
    def __init__(self, config: TamperConfig | None = None) -> None:
        self.cfg = config or TamperConfig()
        self.reset()

    def reset(self) -> None:
        self._warm: list[np.ndarray] = []
        self.baseline_sharpness: float | None = None
        self.reference: np.ndarray | None = None
        self._candidate: str | None = None
        self._candidate_since: float | None = None
        self._normal_since: float | None = None
        self._prev_gray: np.ndarray | None = None
        self._identical_since: float | None = None
        self._shift_ref: np.ndarray | None = None
        self._shift_stable_since: float | None = None
        self.state = TamperState(tampered=False)

    @property
    def ready(self) -> bool:
        return self.reference is not None

    def update(self, frame: np.ndarray, now: float) -> TamperState:
        """Analyse one frame taken at time `now` (seconds) and return the current state."""
        gray = _small_gray(frame)
        mean, std = float(gray.mean()), float(gray.std())
        sharp = _sharpness(gray)
        struct = _structure(gray)

        # Frozen-feed tracking runs on raw pixels, independent of the baseline.
        if self._prev_gray is not None and float(np.abs(gray.astype(np.int16) - self._prev_gray).mean()) <= self.cfg.frozen_diff:
            self._identical_since = self._identical_since if self._identical_since is not None else now
        else:
            self._identical_since = None
        self._prev_gray = gray.astype(np.int16)

        if not self.ready:
            # Learn the normal view, but never from an already-covered camera.
            if not (std < self.cfg.flat_std and (mean < self.cfg.dark_mean or mean > self.cfg.bright_mean)):
                self._warm.append(gray)
            if len(self._warm) >= self.cfg.warmup_frames:
                self.reference = _structure(np.median(np.stack(self._warm), axis=0).astype(np.uint8))
                self.baseline_sharpness = float(np.median([_sharpness(g) for g in self._warm]))
                self._warm = []
            self.state = TamperState(tampered=False, metrics={"warming_up": True})
            return self.state

        corr = _correlation(struct, self.reference)
        metrics = {"mean": round(mean, 1), "std": round(std, 1), "sharpness": round(sharp, 1),
                   "baseline_sharpness": round(self.baseline_sharpness or 0, 1), "scene_correlation": round(corr, 3)}
        kind, score, reason = self._classify(mean, std, sharp, corr, now)

        if kind is None:
            self._candidate = self._candidate_since = None
            self._normal_since = self._normal_since if self._normal_since is not None else now
            if self.state.tampered and now - self._normal_since >= self.cfg.clear_seconds:
                self.state = TamperState(tampered=False)
            if not self.state.tampered:
                # Follow slow, legitimate changes (daylight, seasons).
                a = self.cfg.adapt_rate
                self.reference = (1 - a) * self.reference + a * struct
                self.baseline_sharpness = (1 - a) * self.baseline_sharpness + a * sharp
        else:
            self._normal_since = None
            if kind != self._candidate:
                self._candidate, self._candidate_since = kind, now
            if now - self._candidate_since >= self.cfg.persist_seconds or (self.state.tampered and self.state.tamper_type == kind):
                self.state = TamperState(tampered=True, tamper_type=kind, score=score, reason=reason)
            if kind == "scene_changed":
                self._maybe_rebaseline(struct, sharp, now)
        self.state.metrics = metrics
        return self.state

    def _classify(self, mean: float, std: float, sharp: float, corr: float, now: float):
        c = self.cfg
        if std < c.flat_std and mean < c.dark_mean:
            return "blackout", min(1.0, 1 - mean / 255 + 0.1), f"Image went dark and flat (brightness {mean:.0f}/255, contrast {std:.1f})"
        if std < c.flat_std and mean > c.bright_mean:
            return "whiteout", min(1.0, mean / 255), f"Image washed out (brightness {mean:.0f}/255): camera may be blinded"
        if self._identical_since is not None and now - self._identical_since >= c.frozen_seconds:
            return "frozen", 0.8, f"Identical frames for {now - self._identical_since:.0f}s: feed frozen or replayed"
        base = self.baseline_sharpness or 0
        if base >= c.min_baseline_sharpness and sharp < base * c.blur_ratio:
            return "defocused", min(1.0, 1 - sharp / base), f"Sharpness fell to {100 * sharp / base:.0f}% of normal: lens blurred or covered"
        if corr < c.scene_correlation:
            return "scene_changed", min(1.0, 1 - max(corr, 0)), f"View no longer matches the normal scene (similarity {max(corr, 0):.2f})"
        return None, 0.0, None

    def _maybe_rebaseline(self, struct: np.ndarray, sharp: float, now: float) -> None:
        """Accept a moved camera's new view once it has been steady for a while.
        The alert has already been raised; this only stops the alarm from lasting forever."""
        if self._shift_ref is None or _correlation(struct, self._shift_ref) < 0.8:
            self._shift_ref, self._shift_stable_since = struct, now
            return
        if now - self._shift_stable_since >= self.cfg.rebaseline_seconds:
            self.reference, self.baseline_sharpness = struct, sharp
            self._shift_ref = self._shift_stable_since = None
