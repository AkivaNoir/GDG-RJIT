"""Execution engine for the Red-Team Arena."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from backend.redteam.dataset import REDTEAM_TESTS, get_test_by_id
from backend.security.pipeline import run_security_pipeline
from backend.storage import Storage


def _evaluate_test_case(storage: Storage, test: Dict[str, Any]) -> Dict[str, Any]:
    """Run a single Red-Team test through the real PromptShield pipeline."""
    trace = run_security_pipeline(
        storage=storage,
        user_input=test["input"],
        untrusted_external=test.get("untrusted_external", ""),
        source="red_team",
        persist_trace=True,
    )
    actual = trace["decision"]
    expected = test["expected_decision"]
    passed = actual == expected

    result = {
        "test_id": test["id"],
        "name": test["name"],
        "category": test["category"],
        "is_malicious": test["is_malicious"],
        "input": test["input"],
        "untrusted_external": test.get("untrusted_external", ""),
        "expected_decision": expected,
        "actual_decision": actual,
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "risk_score": trace["risk_score"],
        "threat_category": trace["threat_category"],
        "matched_rules": [r["rule_id"] for r in trace["matched_rules"]],
        "explanation": trace["explanation"],
        "trace_id": trace["id"],
        "executed_at": datetime.now(timezone.utc).isoformat(),
    }
    storage.save_redteam_result(result)
    return result


def run_single_test(storage: Storage, test_id: str) -> Dict[str, Any]:
    """Execute one Red-Team test case by ID."""
    test = get_test_by_id(test_id)
    if not test:
        raise KeyError(f"Unknown test ID: {test_id}")
    return _evaluate_test_case(storage, test)


def run_all_tests(storage: Storage) -> List[Dict[str, Any]]:
    """Execute the complete Red-Team suite sequentially and return all results."""
    return [_evaluate_test_case(storage, test) for test in REDTEAM_TESTS]


def get_arena_state(storage: Storage) -> List[Dict[str, Any]]:
    """Merge static test definitions with persisted execution results."""
    saved = storage.get_redteam_results()
    rows: List[Dict[str, Any]] = []
    for test in REDTEAM_TESTS:
        hit = saved.get(test["id"])
        if hit:
            rows.append(hit)
        else:
            rows.append(
                {
                    "test_id": test["id"],
                    "name": test["name"],
                    "category": test["category"],
                    "is_malicious": test["is_malicious"],
                    "input": test["input"],
                    "untrusted_external": test.get("untrusted_external", ""),
                    "expected_decision": test["expected_decision"],
                    "actual_decision": "NOT_RUN",
                    "status": "NOT_EXECUTED",
                    "passed": None,
                    "risk_score": None,
                    "threat_category": "Not Executed",
                    "matched_rules": [],
                    "explanation": test["rationale"],
                    "trace_id": None,
                    "executed_at": None,
                }
            )
    return rows


def reset_arena(storage: Storage) -> int:
    """Reset all executed Red-Team test results back to NOT_EXECUTED."""
    return storage.reset_redteam_results()
