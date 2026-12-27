#!/usr/bin/env python3
"""Synthetic log generator and ML anomaly detection evaluator.

Generates realistic normal VMS activity + injected attacks and evaluates the
scikit-learn IsolationForest anomaly detection model, reporting precision,
recall, F1-score, and sample explanations.

Usage:
    python scripts/generate_synthetic_logs.py [--events 1000] [--attack-ratio 0.08] [--export-csv]
"""

from __future__ import annotations

import argparse
import csv
import os
import sys

# Add cyber_analytics root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.ml.anomaly import MLAnomalyDetector  # noqa: E402
from app.ml.synthetic import SyntheticEvent, generate_synthetic_dataset  # noqa: E402


def evaluate_detector(
    dataset: list[SyntheticEvent],
    train_ratio: float = 0.65,
) -> dict[str, float]:
    """Train ML Anomaly Detector on normal baseline and evaluate on holdout set."""
    split_idx = int(len(dataset) * train_ratio)
    train_items = dataset[:split_idx]
    test_items = dataset[split_idx:]

    # Train only on normal historical events from the training split
    train_events = [item.event for item in train_items if not item.is_attack]

    detector = MLAnomalyDetector(contamination=0.04, n_estimators=100, score_threshold=0.65)
    detector.fit_from_events(train_events)

    tp = fp = tn = fn = 0
    sample_explanations: list[tuple[str, float, str]] = []

    history_for_features = list(train_events)

    for item in test_items:
        res = detector.detect(item.event, history=history_for_features)
        history_for_features.append(item.event)

        predicted_attack = res.is_anomaly
        actual_attack = item.is_attack

        if predicted_attack and actual_attack:
            tp += 1
            if len(sample_explanations) < 5:
                sample_explanations.append((item.attack_type or "ANOMALY", res.anomaly_score, res.explanation))
        elif predicted_attack and not actual_attack:
            fp += 1
        elif not predicted_attack and not actual_attack:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / len(test_items) if test_items else 0.0

    print("=" * 65)
    print("      CYBERSECURITY ANALYTICS ML ANOMALY DETECTION REPORT")
    print("=" * 65)
    print(f"Training events (normal):  {len(train_events)}")
    print(f"Test events evaluated:    {len(test_items)} (Attacks: {tp + fn}, Normal: {tn + fp})")
    print("-" * 65)
    print(f"Confusion Matrix:         TP={tp}  FP={fp}  FN={fn}  TN={tn}")
    print(f"Precision:                {precision * 100:.2f}%")
    print(f"Recall:                   {recall * 100:.2f}%")
    print(f"F1-Score:                 {f1 * 100:.2f}%")
    print(f"Accuracy:                 {accuracy * 100:.2f}%")
    print("-" * 65)
    print("SAMPLE DETECTIONS WITH EXPLAINABILITY:")
    for atk_name, score, reason in sample_explanations:
        print(f" • [{atk_name}] Score: {score:.3f}")
        print(f"   Reason: {reason}")
    print("=" * 65)

    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "tp": float(tp),
        "fp": float(fp),
        "fn": float(fn),
        "tn": float(tn),
    }


def export_dataset_csv(dataset: list[SyntheticEvent], out_path: str = "synthetic_security_events.csv") -> None:
    """Export the generated synthetic dataset to a CSV file."""
    with open(out_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "timestamp", "event_type", "user_id", "username_attempted",
            "ip_address", "user_agent", "device_fingerprint",
            "camera_id", "video_id", "success", "is_attack", "attack_type"
        ])
        for item in dataset:
            e = item.event
            writer.writerow([
                e.timestamp.isoformat(), e.event_type, e.user_id, e.username_attempted,
                e.ip_address, e.user_agent, e.device_fingerprint,
                e.camera_id, e.video_id, e.success, item.is_attack, item.attack_type or ""
            ])
    print(f"[+] Exported {len(dataset)} synthetic security events to {out_path}")


def main():
    parser = argparse.ArgumentParser(description="Synthetic Log Generator & ML Anomaly Evaluator")
    parser.add_argument("--days", type=int, default=7, help="Days of normal background activity")
    parser.add_argument("--events-per-day", type=int, default=120, help="Average events per day")
    parser.add_argument("--attacks", type=int, default=30, help="Number of attacks to inject")
    parser.add_argument("--export-csv", action="store_true", help="Save synthetic dataset as CSV")
    parser.add_argument("--csv-path", default="synthetic_security_events.csv", help="Path for CSV export")
    args = parser.parse_args()

    print("[*] Generating synthetic security telemetry...")
    dataset = generate_synthetic_dataset(
        num_normal_days=args.days,
        events_per_day=args.events_per_day,
        attack_count=args.attacks,
    )
    print(f"[+] Total generated events: {len(dataset)}")

    if args.export_csv:
        export_dataset_csv(dataset, args.csv_path)

    print("[*] Training IsolationForest and evaluating anomaly detection performance...")
    metrics = evaluate_detector(dataset)

    if metrics["f1"] < 0.70:
        print("[!] Warning: F1 score is below 70%")
        sys.exit(1)
    else:
        print("[+] ML Anomaly Detection evaluation completed successfully!")


if __name__ == "__main__":
    main()
