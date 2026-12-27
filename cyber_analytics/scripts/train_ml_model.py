#!/usr/bin/env python3
"""Train the anomaly model on the synthetic dataset, evaluate it, and save it.

The backend loads ml_models/anomaly_model.pkl at startup (and trains it itself
if the file is missing), so running this is only needed to change the dataset
size or to get the evaluation report and the dataset as files.

Usage (from cyber_analytics/):
    ..\\.venv\\Scripts\\python.exe scripts/train_ml_model.py [--days 28] [--events-per-day 150]
        [--attacks 40] [--seed 42] [--export-csv]

Writes ml_models/anomaly_model.pkl, ml_models/anomaly_report.json and, with
--export-csv, ml_models/synthetic_dataset.csv. Restart the backend to load a new model.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.ml import pretrain  # noqa: E402


def print_report(report: dict) -> None:
    d, sp, m, mt = report["dataset"], report["split"], report["model"], report["metrics"]
    cm = mt["confusion_matrix"]
    line = "=" * 68
    print(line)
    print("  ANOMALY DETECTION MODEL: TRAINING AND EVALUATION REPORT")
    print(line)
    print(f"Dataset:      {d['source']}")
    print(f"              {d['days']} days, users {', '.join(d['users'])}")
    print(f"              {d['normal_events']} normal events, {d['attack_events']} attack events")
    print(f"Split:        first {sp['train_days']} days train ({sp['train_events']} normal events), "
          f"last {sp['test_days']} days test ({sp['test_events']} events, {sp['test_attacks']} attacks)")
    print(f"Model:        {m['algorithm']}")
    print(f"              features: {', '.join(m['features'])}")
    print(f"              trees={m['n_estimators']} contamination={m['contamination']} threshold={m['score_threshold']}")
    print("-" * 68)
    print(f"Confusion matrix:   TP={cm['tp']}  FP={cm['fp']}  FN={cm['fn']}  TN={cm['tn']}")
    print(f"Precision:          {mt['precision'] * 100:.2f}%")
    print(f"Recall:             {mt['recall'] * 100:.2f}%")
    print(f"F1-score:           {mt['f1'] * 100:.2f}%")
    print(f"Accuracy:           {mt['accuracy'] * 100:.2f}%")
    print(f"False-positive rate:{mt['false_positive_rate'] * 100:6.2f}%")
    print("-" * 68)
    print("Detection by attack type (test days):")
    for name, s in mt["per_attack_type"].items():
        print(f"  {name:<34} {s['detected']:>4} / {s['total']}")
    print("Sample detections:")
    for s in mt["sample_detections"]:
        print(f"  [{s['attack']}] {s['user']} score {s['score']}: {'; '.join(s['reasons'])}")
    if mt["sample_false_alarms"]:
        print("Sample false alarms:")
        for s in mt["sample_false_alarms"]:
            print(f"  {s['user']} {s['event_type']} score {s['score']}: {'; '.join(s['reasons'])}")
    print(line)


def export_csv(dataset, path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "event_type", "user_id", "ip_hash", "device_fingerprint", "user_agent",
                    "camera_id", "video_id", "success", "is_attack", "attack_type"])
        for item in dataset:
            e = item.event
            w.writerow([e.timestamp.isoformat(), e.event_type, e.user_id, e.ip_address, e.device_fingerprint,
                        e.user_agent, e.camera_id or "", e.video_id or "", e.success, item.is_attack,
                        item.attack_type or ""])


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--days", type=int, default=pretrain.DEFAULTS["days"])
    p.add_argument("--events-per-day", type=int, default=pretrain.DEFAULTS["events_per_day"])
    p.add_argument("--attacks", type=int, default=pretrain.DEFAULTS["attacks"])
    p.add_argument("--seed", type=int, default=pretrain.DEFAULTS["seed"])
    p.add_argument("--train-ratio", type=float, default=pretrain.DEFAULTS["train_ratio"])
    p.add_argument("--export-csv", action="store_true", help="also save the dataset as CSV")
    args = p.parse_args()

    print("Generating the synthetic dataset and training...")
    model, report, dataset = pretrain.train_and_evaluate(
        days=args.days, events_per_day=args.events_per_day, attacks=args.attacks,
        seed=args.seed, train_ratio=args.train_ratio)
    pretrain.save(model, report, [i.event for i in dataset if not i.is_attack])
    report_path = pretrain.MODEL_DIR / "anomaly_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print_report(report)
    print(f"Model saved:  {pretrain.MODEL_PATH}")
    print(f"Report saved: {report_path}")
    if args.export_csv:
        csv_path = pretrain.MODEL_DIR / "synthetic_dataset.csv"
        export_csv(dataset, csv_path)
        print(f"Dataset CSV:  {csv_path} ({len(dataset)} rows)")
    print("Restart the cyber backend to load the new model.")


if __name__ == "__main__":
    main()
