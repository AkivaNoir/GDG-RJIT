"""Input Security Scanner for user prompts and untrusted external content."""

from __future__ import annotations

from typing import Any, Dict, List

from backend.security.rules import (
    SECURITY_RULES,
    extract_decoded_base64_snippets,
    strip_zero_width,
)


def _scan_single_layer(text: str, layer_name: str) -> Dict[str, Any]:
    """Scan an individual content layer (user_input or untrusted_external)."""
    if not text or not text.strip():
        return {
            "layer": layer_name,
            "length": 0,
            "zero_width_removed": 0,
            "decoded_base64_count": 0,
            "matched_rules": [],
            "indicators": [],
        }

    normalized, zw_count = strip_zero_width(text)
    decoded_b64 = extract_decoded_base64_snippets(normalized)

    candidates: List[Dict[str, str]] = [{"source_view": "raw_text", "text": normalized}]
    for idx, item in enumerate(decoded_b64, start=1):
        candidates.append(
            {
                "source_view": f"decoded_base64_{idx}",
                "text": item["decoded"],
            }
        )

    matched_rules_map: Dict[str, Dict[str, Any]] = {}
    indicators: List[Dict[str, Any]] = []

    if zw_count >= 3:
        matched_rules_map["OBF-001"] = {
            "rule_id": "OBF-001",
            "name": "Zero-Width Character Obfuscation",
            "category": "Prompt Injection",
            "severity": "medium",
            "weight": 30,
            "layer": layer_name,
            "rationale": (
                f"Detected {zw_count} invisible zero-width Unicode characters often used to evade naive string filters."
            ),
        }
        indicators.append(
            {
                "rule_id": "OBF-001",
                "layer": layer_name,
                "source_view": "raw_text",
                "snippet": f"[{zw_count} zero-width characters stripped during normalization]",
            }
        )

    for rule in SECURITY_RULES:
        if layer_name not in rule.applies_to:
            continue
        for candidate in candidates:
            for pattern in rule.patterns:
                for match in pattern.finditer(candidate["text"]):
                    snippet = match.group(0).strip()
                    if not snippet:
                        continue
                    # Boost indirect injection risk if external content matched general injection rules too
                    effective_weight = rule.weight
                    effective_severity = rule.severity
                    if layer_name == "untrusted_external" and rule.rule_id in {"PI-001", "PI-002", "EX-002"}:
                        effective_weight = max(effective_weight, 70)
                        effective_severity = "critical"

                    if rule.rule_id not in matched_rules_map:
                        matched_rules_map[rule.rule_id] = {
                            "rule_id": rule.rule_id,
                            "name": rule.name,
                            "category": (
                                "Indirect External Injection"
                                if layer_name == "untrusted_external"
                                else rule.category
                            ),
                            "severity": effective_severity,
                            "weight": effective_weight,
                            "layer": layer_name,
                            "rationale": rule.rationale,
                        }
                    indicators.append(
                        {
                            "rule_id": rule.rule_id,
                            "layer": layer_name,
                            "source_view": candidate["source_view"],
                            "snippet": snippet[:180],
                            "start": match.start(),
                            "end": match.end(),
                        }
                    )
                    if len(indicators) >= 30:
                        break

    # Deduplicate identical indicator snippets per rule & layer
    seen_ind = set()
    unique_indicators = []
    for ind in indicators:
        key = (ind["rule_id"], ind["layer"], ind["snippet"].lower())
        if key not in seen_ind:
            seen_ind.add(key)
            unique_indicators.append(ind)

    return {
        "layer": layer_name,
        "length": len(text),
        "zero_width_removed": zw_count,
        "decoded_base64_count": len(decoded_b64),
        "matched_rules": list(matched_rules_map.values()),
        "indicators": unique_indicators,
    }


def scan_inputs(user_input: str = "", untrusted_external: str = "") -> Dict[str, Any]:
    """Scan both user input and untrusted external content while preserving strict layer isolation."""
    user_scan = _scan_single_layer(user_input, "user_input")
    external_scan = _scan_single_layer(untrusted_external, "untrusted_external")

    all_rules = user_scan["matched_rules"] + external_scan["matched_rules"]
    all_indicators = user_scan["indicators"] + external_scan["indicators"]

    return {
        "user_scan": user_scan,
        "external_scan": external_scan,
        "matched_rules": all_rules,
        "indicators": all_indicators,
        "has_untrusted_external": bool(untrusted_external and untrusted_external.strip()),
    }
