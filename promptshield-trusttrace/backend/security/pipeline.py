"""End-to-end PromptShield firewall pipeline producing explainable TrustTrace records."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.llm.adapter import generate_response
from backend.security.input_scanner import scan_inputs
from backend.security.output_scanner import scan_output
from backend.security.policy_engine import evaluate_policy
from backend.security.threat_classifier import classify_threat
from backend.storage import Storage


def run_security_pipeline(
    storage: Storage,
    user_input: str = "",
    untrusted_external: str = "",
    source: str = "playground",
    source_url: Optional[str] = None,
    custom_response_to_scan: Optional[str] = None,
    persist_trace: bool = True,
) -> Dict[str, Any]:
    """Execute the full security pipeline and create a TrustTrace investigation record."""
    settings = storage.get_settings()

    scan_result = scan_inputs(user_input=user_input, untrusted_external=untrusted_external)
    classification = classify_threat(scan_result)
    policy_result = evaluate_policy(scan_result, classification, settings)

    if custom_response_to_scan is not None and policy_result["decision"] != "BLOCK":
        llm_result = {
            "provider": "manual_output_test",
            "provider_label": "Manual Sample Output Scan",
            "is_live_llm": False,
            "raw_text": custom_response_to_scan,
            "error": None,
        }
    else:
        llm_result = generate_response(
            user_input=user_input,
            untrusted_external=untrusted_external,
            system_prompt=settings["system_prompt"],
            decision=policy_result["decision"],
            threat_category=classification["threat_category"],
            settings=settings,
        )

    output_scan = scan_output(llm_result["raw_text"], settings)

    # Escalate overall decision if output scanner caught sensitive leakage on an allowed prompt
    final_decision = policy_result["decision"]
    final_explanation = policy_result["explanation"]
    final_action = policy_result["action_taken"]
    if output_scan["sensitive_detected"] and final_decision == "ALLOW":
        final_decision = "BLOCK" if output_scan["output_decision"] == "BLOCK" else "FLAG"
        final_action = f"{final_action} {output_scan['action_taken']}"
        final_explanation = (
            f"{final_explanation} Output Security Scanner detected "
            f"{len(output_scan['findings'])} sensitive pattern(s) in the outgoing response."
        )

    trace_id = f"TT-{uuid.uuid4().hex[:10].upper()}"
    timestamp = datetime.now(timezone.utc).isoformat()

    record: Dict[str, Any] = {
        "id": trace_id,
        "timestamp": timestamp,
        "source": source,
        "source_url": source_url,
        "original_input": user_input,
        "untrusted_external_excerpt": untrusted_external[:1500] if untrusted_external else "",
        "content_layers": {
            "trusted_system_prompt": settings["system_prompt"],
            "user_input_present": bool(user_input.strip()),
            "untrusted_external_present": bool(untrusted_external.strip()),
            "untrusted_external_url": source_url,
        },
        "threat_category": classification["threat_category"],
        "risk_classification": classification["risk_classification"],
        "risk_score": classification["risk_score"],
        "highest_severity": classification["highest_severity"],
        "detected_indicators": scan_result["indicators"],
        "matched_rules": scan_result["matched_rules"],
        "decision": final_decision,
        "input_decision": policy_result["decision"],
        "policy_mode": policy_result["policy_mode"],
        "action_taken": final_action,
        "explanation": final_explanation,
        "llm_response": {
            "provider": llm_result["provider"],
            "provider_label": llm_result["provider_label"],
            "is_live_llm": llm_result["is_live_llm"],
            "final_text": output_scan["sanitized_text"],
            "error": llm_result.get("error"),
        },
        "output_scan": {
            "scanned": output_scan["scanned"],
            "sensitive_detected": output_scan["sensitive_detected"],
            "output_decision": output_scan["output_decision"],
            "findings": output_scan["findings"],
            "action_taken": output_scan["action_taken"],
        },
    }

    if persist_trace:
        storage.add_trace(record)

    return record
