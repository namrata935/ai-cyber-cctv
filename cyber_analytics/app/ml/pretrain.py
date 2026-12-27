"""Pretrain the anomaly model on the synthetic dataset, evaluate it, save it.

The live system's own database starts nearly empty, so the Isolation Forest is
first trained on several weeks of synthetic operator activity (app/ml/synthetic.py).
The dataset is put in the same form live events have (keyed-hash IPs, device
fingerprint = hash of user agent + IP) so the model's features mean the same
thing at training and at scoring time.

Evaluation: the first ``train_ratio`` of the days (normal events only) train the
model; every event on the remaining days is scored, in time order, with the same
24-hour history the live scorer uses. The model that is saved is then refitted
on all normal events.
"""

from __future__ import annotations

import hashlib
import logging
import pickle
import time
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any

import sklearn

from app.config import settings
from app.ml.anomaly import MLAnomalyDetector
from app.ml.features import FEATURE_NAMES, extract_features_from_event
from app.ml.synthetic import SyntheticEvent, generate_synthetic_dataset
from app.models import SecurityEvent
from app.privacy import device_fingerprint, hmac_hex

logger = logging.getLogger("cyber_analytics.ml")

FORMAT_VERSION = 1
MODEL_DIR = Path(__file__).resolve().parents[2] / "ml_models"
MODEL_PATH = MODEL_DIR / "anomaly_model.pkl"

DEFAULTS = {"days": 28, "events_per_day": 150, "attacks": 40, "seed": 42, "train_ratio": 0.6}
HISTORY_WINDOW = timedelta(hours=24)  # same window app/ml/live.py uses


def _secret_digest() -> str:
    """Identifies the HMAC secret without storing it: hashed IPs only match under the same secret."""
    return hashlib.sha256(settings.cyber_hmac_secret.encode("utf-8")).hexdigest()[:16]


def to_live_form(item: SyntheticEvent) -> SyntheticEvent:
    """Copy of a synthetic event with the IP and device fingerprint stored as live ingestion stores them."""
    e = item.event
    raw_ip = e.ip_address or "unknown"
    ua = e.user_agent or ""
    live = SecurityEvent(
        id=e.id, timestamp=e.timestamp, event_type=e.event_type, user_id=e.user_id,
        username_attempted=e.username_attempted, ip_address=hmac_hex(raw_ip, settings.cyber_hmac_secret),
        user_agent=ua or None, device_fingerprint=device_fingerprint(ua, raw_ip), camera_id=e.camera_id,
        video_id=e.video_id, success=e.success, event_metadata=dict(e.event_metadata or {}),
    )
    return SyntheticEvent(event=live, is_attack=item.is_attack, attack_type=item.attack_type)


def build_dataset(days: int, events_per_day: int, attacks: int, seed: int) -> list[SyntheticEvent]:
    raw = generate_synthetic_dataset(num_normal_days=days, events_per_day=events_per_day,
                                     attack_count=attacks, seed=seed)
    return [to_live_form(item) for item in raw]


def evaluate(detector: MLAnomalyDetector, train: list[SecurityEvent], test: list[SyntheticEvent]) -> dict[str, Any]:
    """Score each test event in time order against its user's preceding 24 hours."""
    history: dict[str, list[SecurityEvent]] = {}
    for e in train:
        history.setdefault(e.user_id or "", []).append(e)

    # Pass 1: each event's history and features (independent of the model's scores).
    contexts: list[list[SecurityEvent]] = []
    rows: list[list[float]] = []
    for item in test:
        e = item.event
        user_hist = history.setdefault(e.user_id or "", [])
        since = e.timestamp - HISTORY_WINDOW
        recent = [h for h in user_hist[-500:] if h.timestamp >= since]
        feats = extract_features_from_event(e, history=recent, baseline=detector.baselines.get(e.user_id or ""))
        contexts.append(recent)
        rows.append([feats[name] for name in FEATURE_NAMES])
        user_hist.append(e)
    ml_scores = detector.score_matrix(rows)

    # Pass 2: the hybrid decision for each event.
    tp = fp = tn = fn = 0
    per_attack: dict[str, dict[str, int]] = {}
    samples: list[dict[str, Any]] = []
    false_alarms: list[dict[str, Any]] = []
    for item, recent, ml_score in zip(test, contexts, ml_scores):
        e = item.event
        res = detector.detect(e, history=recent, ml_score=ml_score)

        if item.is_attack:
            stats = per_attack.setdefault(item.attack_type or "ATTACK", {"detected": 0, "total": 0})
            stats["total"] += 1
            if res.is_anomaly:
                tp += 1
                stats["detected"] += 1
                if len(samples) < 6 and all(s["attack"] != item.attack_type for s in samples[-1:]):
                    samples.append({"attack": item.attack_type, "user": e.user_id, "score": round(res.anomaly_score, 3),
                                    "reasons": res.reasons})
            else:
                fn += 1
        elif res.is_anomaly:
            fp += 1
            if len(false_alarms) < 5:
                false_alarms.append({"user": e.user_id, "event_type": e.event_type, "score": round(res.anomaly_score, 3),
                                     "reasons": res.reasons})
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    total = tp + fp + tn + fn
    return {
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "per_attack_type": per_attack, "sample_detections": samples, "sample_false_alarms": false_alarms,
    }


def train_and_evaluate(days: int = DEFAULTS["days"], events_per_day: int = DEFAULTS["events_per_day"],
                       attacks: int = DEFAULTS["attacks"], seed: int = DEFAULTS["seed"],
                       train_ratio: float = DEFAULTS["train_ratio"]) -> tuple[MLAnomalyDetector, dict[str, Any], list[SyntheticEvent]]:
    """Return (model fitted on all normal events, evaluation report, dataset)."""
    started = time.time()
    dataset = build_dataset(days, events_per_day, attacks, seed)
    first_day = min(i.event.timestamp for i in dataset).replace(hour=0, minute=0, second=0, microsecond=0)
    split_at = first_day + timedelta(days=max(1, round(days * train_ratio)))
    train_normal = [i.event for i in dataset if i.event.timestamp < split_at and not i.is_attack]
    test = [i for i in dataset if i.event.timestamp >= split_at]

    params = {"contamination": 0.04, "n_estimators": 100, "score_threshold": 0.65}
    eval_model = MLAnomalyDetector(**params).fit_from_events(train_normal)
    metrics = evaluate(eval_model, train_normal, test)

    all_normal = [i.event for i in dataset if not i.is_attack]
    model = MLAnomalyDetector(**params).fit_from_events(all_normal)

    report = {
        "dataset": {
            "source": "synthetic (app/ml/synthetic.py)", "days": days, "seed": seed,
            "users": sorted({i.event.user_id for i in dataset if i.event.user_id}),
            "normal_events": len(all_normal), "attack_events": sum(i.is_attack for i in dataset),
            "attack_types": dict(Counter(i.attack_type for i in dataset if i.is_attack)),
        },
        "split": {"train_days": (split_at - first_day).days, "test_days": days - (split_at - first_day).days,
                  "train_events": len(train_normal), "test_events": len(test),
                  "test_attacks": sum(i.is_attack for i in test)},
        "model": {"algorithm": "IsolationForest + per-user baseline (hybrid score)", "features": FEATURE_NAMES,
                  **params, "trained_on_events": len(all_normal)},
        "metrics": metrics,
        "training_seconds": round(time.time() - started, 1),
    }
    return model, report, dataset


def save(model: MLAnomalyDetector, report: dict[str, Any], normal_events: list[SecurityEvent],
         path: Path = MODEL_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {"format": FORMAT_VERSION, "sklearn": sklearn.__version__, "secret": _secret_digest(),
              "saved_at": time.time(), "model": model, "report": report, "normal_events": normal_events}
    tmp = path.with_suffix(".tmp")
    with tmp.open("wb") as f:
        pickle.dump(bundle, f)
    tmp.replace(path)


def load(path: Path = MODEL_PATH) -> dict[str, Any] | None:
    """Return the saved bundle, or None if it is missing or was made for another secret / sklearn."""
    if not path.exists():
        return None
    try:
        with path.open("rb") as f:
            bundle = pickle.load(f)  # our own file, written by save()
    except Exception:
        logger.warning("could not read %s; retraining", path)
        return None
    if (bundle.get("format") != FORMAT_VERSION or bundle.get("sklearn") != sklearn.__version__
            or bundle.get("secret") != _secret_digest()):
        logger.info("saved anomaly model is out of date; retraining")
        return None
    return bundle


def load_or_train() -> dict[str, Any]:
    bundle = load()
    if bundle is not None:
        return bundle
    model, report, dataset = train_and_evaluate()
    normal = [i.event for i in dataset if not i.is_attack]
    save(model, report, normal)
    m = report["metrics"]
    logger.info("anomaly model pretrained on %d synthetic events (precision %.2f, recall %.2f, F1 %.2f)",
                len(normal), m["precision"], m["recall"], m["f1"])
    return {"model": model, "report": report, "normal_events": normal, "saved_at": time.time()}
