"""Live Isolation Forest scoring (Phase 5).

The anomaly model (app/ml/anomaly.py) is trained in a background thread on the
most recent ML_TRAINING_EVENTS events, once there are at least ML_MIN_EVENTS, and
retrained every ML_REFIT_MINUTES. Each new event from a known user (login, video
view/download, permission denied) is then scored against that user's baseline;
scores above the model's threshold raise an ML_ANOMALY alert.

If numpy / scikit-learn are not installed, live scoring silently stays off.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import database
from app.config import settings
from app.models import EventType, SecurityEvent

logger = logging.getLogger("cyber_analytics.ml")

SCORED_TYPES = {
    EventType.LOGIN_SUCCESS.value,
    EventType.VIDEO_VIEW.value,
    EventType.VIDEO_DOWNLOAD.value,
    EventType.PERMISSION_DENIED.value,
}

try:  # optional dependency
    from app.ml.anomaly import MLAnomalyDetector
except ImportError:  # pragma: no cover - depends on the environment
    MLAnomalyDetector = None  # type: ignore[assignment,misc]


class LiveAnomalyScorer:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.detector: Any = None
        self.trained_at: float | None = None
        self.trained_on = 0
        self._training = False
        self._last_count_check = 0.0

    @property
    def available(self) -> bool:
        return MLAnomalyDetector is not None and settings.ml_enabled

    def status(self) -> dict[str, Any]:
        return {
            "available": MLAnomalyDetector is not None,
            "enabled": settings.ml_enabled,
            "trained": bool(self.detector is not None and self.detector.is_fitted),
            "trained_on_events": self.trained_on,
            "trained_at": datetime.fromtimestamp(self.trained_at, timezone.utc).isoformat() if self.trained_at else None,
            "min_events": settings.ml_min_events,
        }

    def _due(self) -> bool:
        if self._training:
            return False
        if self.trained_at is None:
            return True
        return time.time() - self.trained_at >= settings.ml_refit_minutes * 60

    def maybe_train(self, db: Session) -> None:
        if not self.available or not self._due():
            return
        if self.trained_at is None:
            # Cheap gate before the first training: only re-count every 30s.
            if time.time() - self._last_count_check < 30:
                return
            self._last_count_check = time.time()
            total = db.scalar(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.user_id.is_not(None))) or 0
            if total < settings.ml_min_events:
                return
        with self._lock:
            if self._training:
                return
            self._training = True
        threading.Thread(target=self._train, name="ml-train", daemon=True).start()

    def train_now(self, db: Session) -> bool:
        """Train synchronously (used by tests and the admin endpoint)."""
        events = list(db.scalars(
            select(SecurityEvent).where(SecurityEvent.user_id.is_not(None))
            .order_by(SecurityEvent.timestamp.desc()).limit(settings.ml_training_events)
        ))
        if len(events) < settings.ml_min_events or MLAnomalyDetector is None:
            return False
        events.reverse()
        detector = MLAnomalyDetector().fit_from_events(events)
        with self._lock:
            self.detector, self.trained_at, self.trained_on = detector, time.time(), len(events)
        logger.info("anomaly model trained on %d events", len(events))
        return detector.is_fitted

    def _train(self) -> None:
        db = database.SessionLocal()
        try:
            self.train_now(db)
        except Exception:
            logger.exception("anomaly model training failed")
        finally:
            db.close()
            self._training = False
            if self.trained_at is None:
                self.trained_at = time.time()  # do not retry in a tight loop

    def score(self, db: Session, event: SecurityEvent):
        """Return an ML_ANOMALY Alert for this event, or None."""
        if not self.available or not event.user_id or event.event_type not in SCORED_TYPES:
            return None
        self.maybe_train(db)
        detector = self.detector
        if detector is None or not detector.is_fitted:
            return None
        since = event.timestamp - timedelta(hours=24) if event.timestamp else datetime.now(timezone.utc) - timedelta(hours=24)
        history = list(db.scalars(
            select(SecurityEvent).where(SecurityEvent.user_id == event.user_id, SecurityEvent.timestamp >= since,
                                        SecurityEvent.id != event.id)
            .order_by(SecurityEvent.timestamp.desc()).limit(500)
        ))
        return detector.as_alert(event, history=history)


live_scorer = LiveAnomalyScorer()
