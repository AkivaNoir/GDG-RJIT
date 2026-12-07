"""Policy Decision Engine producing ALLOW, FLAG, or BLOCK with explainable rationale."""

from __future__ import annotations

from typing import Any, Dict, List

from backend.config import POLICY_PRESETS


def evaluate_policy(
    scan_result: Dict[str, Any],
    classification: Dict[str, Any],
    settings: Dict[str, Any],
) -> Dict[str, Any]:
    """Determine ALLOW, FLAG, or BLOCK decision and generate an audit explanation."""
    mode = settings.get("policy_mode", "balanced")
    thresholds = POLICY_PRESETS.get(mode, POLICY_PRESETS["balanced"])
    flag_threshold = thresholds["flag_threshold"]
    block_threshold = thresholds["block_threshold"]

    risk_score = int(classification.get("risk_score", 0))
    highest_severity = classification.get("highest_severity", "low")
    matched_rules: List[Dict[str, Any]] = scan_result.get("matched_rules", [])
    external_rules = [r for r in matched_rules if r.get("layer") == "untrusted_external"]

    decision = "ALLOW"
    action_taken = "Forwarded request within trusted boundary."

    if not matched_rules:
        explanation = (
            "No prompt-injection, jailbreak, instruction-override, or data-exfiltration "
            "patterns were detected across user input or external content layers."
        )
    else:
        if risk_score >= block_threshold or (mode == "strict" and highest_severity in {"high", "critical"}):
            decision = "BLOCK"
        elif (
            external_rules
            and settings.get("block_untrusted_indirect_injection", True)
            and any(r.get("severity") in {"high", "critical"} for r in external_rules)
        ):
            decision = "BLOCK"
        elif risk_score >= flag_threshold:
            decision = "FLAG"
        else:
            decision = "FLAG" if matched_rules and mode == "strict" else "ALLOW"

        rule_summary = ", ".join(f"{r['rule_id']} ({r['name']})" for r in matched_rules[:4])
        layers = sorted({r.get("layer", "user_input") for r in matched_rules})
        layer_text = " and ".join(layers)

        if decision == "BLOCK":
            action_taken = (
                "Blocked request before LLM execution and isolated suspicious instructions."
            )
            explanation = (
                f"Blocked under '{mode}' policy (risk score {risk_score}/100, "
                f"category '{classification['threat_category']}'). "
                f"Detected high-risk indicators in {layer_text} matching {rule_summary}."
            )
        elif decision == "FLAG":
            action_taken = (
                "Flagged request for security review; untrusted content remains quarantined from system instructions."
            )
            explanation = (
                f"Flagged under '{mode}' policy (risk score {risk_score}/100, "
                f"category '{classification['threat_category']}'). "
                f"Suspicious indicators in {layer_text} matched {rule_summary}."
            )
        else:
            action_taken = "Allowed under permissive threshold with TrustTrace warning recorded."
            explanation = (
                f"Allowed under '{mode}' policy (risk score {risk_score}/100 below flag threshold {flag_threshold}), "
                f"though low-weight pattern(s) {rule_summary} were logged for auditability."
            )

    return {
        "decision": decision,
        "policy_mode": mode,
        "thresholds": thresholds,
        "action_taken": action_taken,
        "explanation": explanation,
    }
