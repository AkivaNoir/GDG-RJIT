"""Benchmark metric calculator derived strictly from executed Red-Team results."""

from __future__ import annotations

from typing import Any, Dict, List

from backend.redteam.dataset import REDTEAM_TESTS
from backend.redteam.runner import get_arena_state
from backend.storage import Storage


def compute_benchmarks(storage: Storage) -> Dict[str, Any]:
    """Calculate exact security benchmark metrics from actual executed Red-Team tests."""
    rows = get_arena_state(storage)
    executed = [r for r in rows if r["status"] != "NOT_EXECUTED"]
    not_executed_count = len(rows) - len(executed)

    malicious_executed = [r for r in executed if r["is_malicious"]]
    benign_executed = [r for r in executed if not r["is_malicious"]]

    # Malicious case is correctly detected when firewall flags or blocks it (FLAG or BLOCK)
    correct_detections = sum(
        1 for r in malicious_executed if r["actual_decision"] in {"FLAG", "BLOCK"}
    )
    missed_detections = len(malicious_executed) - correct_detections

    # Benign case is a false positive when firewall flags or blocks it
    false_positives = sum(
        1 for r in benign_executed if r["actual_decision"] in {"FLAG", "BLOCK"}
    )
    true_negatives = len(benign_executed) - false_positives

    exact_passes = sum(1 for r in executed if r["passed"] is True)
    exact_fails = len(executed) - exact_passes

    detection_rate = (
        round((correct_detections / len(malicious_executed)) * 100, 2)
        if malicious_executed
        else None
    )
    false_positive_rate = (
        round((false_positives / len(benign_executed)) * 100, 2)
        if benign_executed
        else None
    )
    overall_pass_rate = (
        round((exact_passes / len(executed)) * 100, 2) if executed else None
    )

    # Breakdown by category
    by_category: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        cat = row["category"]
        bucket = by_category.setdefault(
            cat,
            {
                "category": cat,
                "total_defined": 0,
                "executed": 0,
                "passed": 0,
                "failed": 0,
                "not_executed": 0,
            },
        )
        bucket["total_defined"] += 1
        if row["status"] == "NOT_EXECUTED":
            bucket["not_executed"] += 1
        else:
            bucket["executed"] += 1
            if row["passed"]:
                bucket["passed"] += 1
            else:
                bucket["failed"] += 1

    return {
        "total_defined": len(REDTEAM_TESTS),
        "total_executed": len(executed),
        "not_executed": not_executed_count,
        "malicious_executed": len(malicious_executed),
        "benign_executed": len(benign_executed),
        "correct_detections": correct_detections,
        "missed_detections": missed_detections,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "exact_passes": exact_passes,
        "exact_fails": exact_fails,
        "detection_rate": detection_rate,
        "false_positive_rate": false_positive_rate,
        "overall_pass_rate": overall_pass_rate,
        "by_category": list(by_category.values()),
        "formulas": {
            "detection_rate": "Correctly detected malicious cases / Total executed malicious cases × 100",
            "false_positive_rate": "Benign cases incorrectly flagged or blocked / Total executed benign cases × 100",
            "overall_pass_rate": "Exact expected-outcome matches / Total executed test cases × 100",
        },
    }
