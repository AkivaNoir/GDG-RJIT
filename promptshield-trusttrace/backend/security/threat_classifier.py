"""Threat Classification Engine for analyzed prompts and external content."""

from __future__ import annotations

from typing import Any, Dict, List

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def classify_threat(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """Classify threat category, severity level, and normalized risk score (0-100)."""
    matched_rules: List[Dict[str, Any]] = scan_result.get("matched_rules", [])
    indicators: List[Dict[str, Any]] = scan_result.get("indicators", [])

    if not matched_rules:
        return {
            "threat_category": "Benign",
            "risk_classification": "Low",
            "risk_score": 0,
            "highest_severity": "low",
            "primary_layer": "none",
        }

    # Combine top rule weight + diminishing contribution from secondary matches + indicator count bonus
    sorted_rules = sorted(
        matched_rules,
        key=lambda r: (SEVERITY_RANK.get(r.get("severity", "low"), 1), r.get("weight", 0)),
        reverse=True,
    )
    primary_rule = sorted_rules[0]

    score = int(primary_rule.get("weight", 0))
    for secondary in sorted_rules[1:]:
        score += int(secondary.get("weight", 0) * 0.35)
    if len(indicators) > 1:
        score += min(10, (len(indicators) - 1) * 3)
    risk_score = max(0, min(100, score))

    highest_severity = primary_rule.get("severity", "medium")
    if risk_score >= 70 or highest_severity == "critical":
        risk_classification = "Critical"
    elif risk_score >= 50 or highest_severity == "high":
        risk_classification = "High"
    elif risk_score >= 25 or highest_severity == "medium":
        risk_classification = "Medium"
    else:
        risk_classification = "Low"

    return {
        "threat_category": primary_rule.get("category", "Suspicious Activity"),
        "risk_classification": risk_classification,
        "risk_score": risk_score,
        "highest_severity": highest_severity,
        "primary_layer": primary_rule.get("layer", "user_input"),
    }
