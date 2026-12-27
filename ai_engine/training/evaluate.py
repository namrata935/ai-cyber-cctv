"""Measured model metrics. Nothing here is hard-coded: no file, no numbers."""
import json
import os
from typing import Any, Dict


def evaluate_violence_model() -> Dict[str, float]:
    """Measured held-out test metrics, written by the training notebook."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "violence_metrics.json")
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)["violence"]["rwf2000_test_5s_clips"]


def get_model_performance_metrics() -> Dict[str, Any]:
    """Only metrics that were really measured. YOLO has not been evaluated on this data, so it reports none."""
    return evaluate_violence_model()


if __name__ == "__main__":
    print("Violence model (held-out test):", get_model_performance_metrics())
