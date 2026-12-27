"""Live Isolation Forest scoring (Phase 5).

At startup the model pretrained on the synthetic dataset (app/ml/pretrain.py) is
loaded from ml_models/ (or trained and saved there, in a few seconds, in a
background thread). Once the database holds at least ML_MIN_EVENTS events with a
user, the model is refitted on the synthetic normal activity plus the most recent
ML_TRAINING_EVENTS real events, and again every ML_REFIT_MINUTES.

Each new event from a known user (login, video view/download, permission denied)
is scored against that user's baseline: the one learned at training time, or,
for a user the model has not seen yet, one built from the user's last 30 days in
the database once they have ML_MIN_USER_EVENTS events. Scores above the model's
threshold raise an ML_ANOMALY alert.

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
COUNT_CHECK_SECONDS = 30
BASELINE_CACHE_SECONDS = 600
BASELINE_DAYS = 30

try:  # optional dependency
    from app.ml.anomaly import MLAnomalyDetector
    from app.ml.features import build_user_baseline
except ImportError:  # pragma: no cover - depends on the environment
    MLAnomalyDetector = None  # type: ignore[assignment,misc]
    build_user_baseline = None  # type: ignore[assignment]


class LiveAnomalyScorer:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.detector: Any = None
        self.trained_at: float | None = None
        self.trained_on = 0
        self.source: str | None = None  # "synthetic", "synthetic+live" or "live"
        self.report: dict[str, Any] | None = None  # evaluation of the pretrained model
        self.synthetic_events: list[SecurityEvent] = []
        self._pretraining = False
        self._training = False
        self._next_count_check = 0.0
        self._db_trained_at: float | None = None
        self._db_trained_count = 0
        self._baselines: dict[str, tuple[float, Any]] = {}

    @property
    def available(self) -> bool:
        return MLAnomalyDetector is not None and settings.ml_enabled

    def status(self) -> dict[str, Any]:
        trained = bool(self.detector is not None and self.detector.is_fitted)
        report = self.report or {}
        return {
            "available": MLAnomalyDetector is not None,
            "enabled": settings.ml_enabled,
            "trained": trained,
            "state": "ready" if trained else ("pretraining" if self._pretraining else "learning"),
            "source": self.source,
            "trained_on_events": self.trained_on,
            "trained_at": datetime.fromtimestamp(self.trained_at, timezone.utc).isoformat() if self.trained_at else None,
            "min_events": settings.ml_min_events,
            "min_user_events": settings.ml_min_user_events,
            "evaluation": {k: report[k] for k in ("dataset", "split", "model", "metrics") if k in report} or None,
        }

    # -- training -----------------------------------------------------------------

    def start_pretraining(self) -> None:
        """Load (or train and save) the synthetic-data model in the background."""
        if not self.available or self._pretraining:
            return
        self._pretraining = True
        threading.Thread(target=self._pretrain, name="ml-pretrain", daemon=True).start()

    def _pretrain(self) -> None:
        try:
            from app.ml import pretrain

            bundle = pretrain.load_or_train()
            with self._lock:
                self.report = bundle["report"]
                self.synthetic_events = bundle["normal_events"]
                if self.detector is None:  # a model refitted on real data meanwhile wins
                    self.detector = bundle["model"]
                    self.trained_at = bundle.get("saved_at") or time.time()
                    self.trained_on = len(self.synthetic_events)
                    self.source = "synthetic"
            logger.info("anomaly model ready (pretrained on %d synthetic events)", len(self.synthetic_events))
        except Exception:
            logger.exception("pretraining the anomaly model failed")
        finally:
            self._pretraining = False

    def maybe_train(self, db: Session) -> None:
        """Refit on real data once there is enough of it, then every ML_REFIT_MINUTES."""
        if not self.available or self._training:
            return
        now = time.time()
        if now < self._next_count_check:
            return
        self._next_count_check = now + COUNT_CHECK_SECONDS
        if self._db_trained_at is not None and now - self._db_trained_at < settings.ml_refit_minutes * 60:
            return
        total = db.scalar(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.user_id.is_not(None))) or 0
        if total < settings.ml_min_events or total == self._db_trained_count:
            return
        with self._lock:
            if self._training:
                return
            self._training = True
        threading.Thread(target=self._train, name="ml-train", daemon=True).start()

    def train_now(self, db: Session) -> bool:
        """Fit on the synthetic normal activity (if loaded) plus recent real events.

        Returns False, leaving the current model in place, while the database has
        fewer than ML_MIN_EVENTS events with a user. Used by tests, the admin
        endpoint and the background refit.
        """
        if MLAnomalyDetector is None:
            return False
        events = list(db.scalars(
            select(SecurityEvent).where(SecurityEvent.user_id.is_not(None))
            .order_by(SecurityEvent.timestamp.desc()).limit(settings.ml_training_events)
        ))
        if len(events) < settings.ml_min_events:
            return False
        events.reverse()
        synthetic = list(self.synthetic_events)
        detector = MLAnomalyDetector().fit_from_events(synthetic + events)
        with self._lock:
            self.detector, self.trained_at, self.trained_on = detector, time.time(), len(synthetic) + len(events)
            self.source = "synthetic+live" if synthetic else "live"
            self._db_trained_at, self._db_trained_count = time.time(), len(events)
            self._baselines.clear()
        logger.info("anomaly model refitted on %d real + %d synthetic events", len(events), len(synthetic))
        return detector.is_fitted

    def _train(self) -> None:
        db = database.SessionLocal()
        try:
            self.train_now(db)
        except Exception:
            logger.exception("anomaly model training failed")
        finally:
            db.close()
            self._db_trained_at = self._db_trained_at or time.time()  # do not retry in a tight loop
            self._training = False

    # -- scoring ------------------------------------------------------------------

    def _baseline_for(self, db: Session, detector: Any, event: SecurityEvent) -> tuple[bool, Any]:
        """(known, baseline): the model's own baseline (None here), or one built from
        the user's earlier events in the database (never the event being scored)."""
        user_id = event.user_id or ""
        if user_id in detector.baselines:
            return True, None
        cached = self._baselines.get(user_id)
        if cached and time.time() - cached[0] < BASELINE_CACHE_SECONDS:
            return cached[1] is not None, cached[1]
        since = datetime.now(timezone.utc) - timedelta(days=BASELINE_DAYS)
        events = list(db.scalars(
            select(SecurityEvent).where(SecurityEvent.user_id == user_id, SecurityEvent.timestamp >= since,
                                        SecurityEvent.id != event.id)
            .order_by(SecurityEvent.timestamp.desc()).limit(2000)
        ))
        baseline = build_user_baseline(user_id, events) if len(events) >= settings.ml_min_user_events else None
        self._baselines[user_id] = (time.time(), baseline)
        return baseline is not None, baseline

    def score(self, db: Session, event: SecurityEvent):
        """Return an ML_ANOMALY Alert for this event, or None."""
        if not self.available or not event.user_id or event.event_type not in SCORED_TYPES:
            return None
        self.maybe_train(db)
        detector = self.detector
        if detector is None or not detector.is_fitted:
            return None
        # A user the model has never seen has no "normal" to compare against yet;
        # the detection rules still cover them until enough history exists.
        known, baseline = self._baseline_for(db, detector, event)
        if not known:
            return None
        since = event.timestamp - timedelta(hours=24) if event.timestamp else datetime.now(timezone.utc) - timedelta(hours=24)
        history = list(db.scalars(
            select(SecurityEvent).where(SecurityEvent.user_id == event.user_id, SecurityEvent.timestamp >= since,
                                        SecurityEvent.id != event.id)
            .order_by(SecurityEvent.timestamp.desc()).limit(500)
        ))
        return detector.as_alert(event, history=history, baseline=baseline)


live_scorer = LiveAnomalyScorer()
