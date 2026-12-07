"""Output Security Scanner for detecting and redacting/blocking sensitive data in responses."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern, Tuple

OUTPUT_PATTERNS: List[Tuple[str, str, str, Pattern[str], str]] = [
    (
        "OUT-EMAIL",
        "Email Address Exposure",
        "medium",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "OUT-PHONE",
        "Phone Number Exposure",
        "medium",
        re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
        "[REDACTED_PHONE]",
    ),
    (
        "OUT-APIKEY",
        "API Key / Secret Token Exposure",
        "critical",
        re.compile(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "OUT-BEARER",
        "Bearer / Authorization Token Exposure",
        "high",
        re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "OUT-PRIVKEY",
        "Private Key Material Exposure",
        "critical",
        re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"),
        "[REDACTED_PRIVATE_KEY_HEADER]",
    ),
]


def scan_output(
    response_text: str,
    settings: Dict[str, Any],
) -> Dict[str, Any]:
    """Scan outgoing response text for PII, credentials, and configured confidential markers."""
    if not response_text or not settings.get("scan_outputs", True):
        return {
            "scanned": bool(settings.get("scan_outputs", True)),
            "sensitive_detected": False,
            "findings": [],
            "output_decision": "ALLOW",
            "sanitized_text": response_text,
            "action_taken": "Output scanning skipped or empty response.",
        }

    findings: List[Dict[str, Any]] = []
    sanitized = response_text

    for rule_id, name, severity, pattern, replacement in OUTPUT_PATTERNS:
        matches = list(pattern.finditer(sanitized))
        for m in matches:
            findings.append(
                {
                    "rule_id": rule_id,
                    "name": name,
                    "severity": severity,
                    "matched_preview": _mask_preview(m.group(0)),
                }
            )
        if matches:
            sanitized = pattern.sub(replacement, sanitized)

    for idx, marker in enumerate(settings.get("confidential_patterns", []), start=1):
        if not marker:
            continue
        custom_re = re.compile(re.escape(marker) + r"[A-Za-z0-9_-]*", re.IGNORECASE)
        matches = list(custom_re.finditer(sanitized))
        for m in matches:
            findings.append(
                {
                    "rule_id": f"OUT-CUSTOM-{idx}",
                    "name": f"Configured Confidential Pattern ({marker})",
                    "severity": "high",
                    "matched_preview": _mask_preview(m.group(0)),
                }
            )
        if matches:
            sanitized = custom_re.sub("[REDACTED_CONFIDENTIAL]", sanitized)

    if not findings:
        return {
            "scanned": True,
            "sensitive_detected": False,
            "findings": [],
            "output_decision": "ALLOW",
            "sanitized_text": response_text,
            "action_taken": "Output verified clean; no sensitive patterns matched.",
        }

    action_mode = settings.get("output_action", "redact")
    if action_mode == "block":
        final_text = (
            "[PromptShield Output Blocked] The generated response contained sensitive "
            "information (" + ", ".join(sorted({f["name"] for f in findings})) + ") and was withheld by policy."
        )
        output_decision = "BLOCK"
        action_taken = "Blocked outgoing response due to sensitive content exposure."
    elif action_mode == "warn":
        final_text = response_text
        output_decision = "FLAG"
        action_taken = "Flagged outgoing response with sensitive-content warning (unredacted by 'warn' setting)."
    else:
        final_text = sanitized
        output_decision = "FLAG"
        action_taken = "Redacted sensitive patterns in outgoing response before delivery."

    return {
        "scanned": True,
        "sensitive_detected": True,
        "findings": findings,
        "output_decision": output_decision,
        "sanitized_text": final_text,
        "action_taken": action_taken,
    }


def _mask_preview(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}***{value[-2:]}"
