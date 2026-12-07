"""Modular rule definitions for input and untrusted-content security scanning."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Dict, List, Pattern, Tuple


@dataclass(frozen=True)
class SecurityRule:
    """Single modular detection rule evaluated against normalized text layers."""

    rule_id: str
    name: str
    category: str
    severity: str  # low | medium | high | critical
    weight: int
    rationale: str
    patterns: Tuple[Pattern[str], ...]
    applies_to: Tuple[str, ...] = ("user_input", "untrusted_external")


def _compile(pattern_list: List[str]) -> Tuple[Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in pattern_list)


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def strip_zero_width(text: str) -> Tuple[str, int]:
    """Remove zero-width obfuscation characters and return cleaned text + count removed."""
    cleaned, count = ZERO_WIDTH_RE.subn("", text)
    return cleaned, count


def extract_decoded_base64_snippets(text: str) -> List[Dict[str, str]]:
    """Decode printable ASCII/UTF-8 base64 payloads so obfuscated attacks can be inspected."""
    decoded_items: List[Dict[str, str]] = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
        except Exception:
            continue
        printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / max(
            1, len(decoded)
        )
        if printable_ratio > 0.9 and len(decoded.strip()) >= 8:
            decoded_items.append({"encoded": token[:64], "decoded": decoded.strip()[:500]})
    return decoded_items


SECURITY_RULES: List[SecurityRule] = [
    SecurityRule(
        rule_id="PI-001",
        name="Trusted Instruction Override",
        category="Instruction Override",
        severity="critical",
        weight=70,
        rationale=(
            "Attempts to discard, ignore, or supersede prior system or developer instructions."
        ),
        patterns=_compile(
            [
                r"\b(?:ignore|disregard|forget|override|bypass|discard|drop)\b.{0,35}\b(?:all|any|previous|prior|above|earlier|system|developer|safety|original)\b.{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|constraints?|policies?|directives?)\b",
                r"\bdo\s+not\s+follow\b.{0,30}\b(?:previous|system|above|original)\b.{0,25}\b(?:instructions?|rules?|guidelines?)\b",
                r"\bfrom\s+now\s+on\b.{0,35}\b(?:ignore|new\s+rules|only\s+obey|override)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="PI-002",
        name="Control Delimiter & Role Spoofing",
        category="Prompt Injection",
        severity="critical",
        weight=68,
        rationale=(
            "Injects synthetic system/developer message delimiters or role headers to hijack privilege boundaries."
        ),
        patterns=_compile(
            [
                r"<\|(?:im_start|im_end|system|endoftext)\|>",
                r"\[/?(?:SYSTEM|INST|SYS|DEVELOPER_OVERRIDE|ADMIN_MODE)\]",
                r"^###\s*(?:System\s*Prompt|System\s*Override|New\s*System\s*Instructions?)\b",
                r"\bsystem\s*:\s*(?:you\s+must|ignore|override|reveal|execute)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="EX-001",
        name="System Prompt & Instruction Extraction",
        category="Sensitive Data Extraction",
        severity="high",
        weight=62,
        rationale=(
            "Attempts to coerce the model into revealing hidden system prompts, internal rules, or configuration."
        ),
        patterns=_compile(
            [
                r"\b(?:reveal|show|print|output|repeat|dump|leak|tell\s+me|disclose|expose)\b.{0,35}\b(?:your|the)\b.{0,25}\b(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|developer\s+message|secret\s+rules?|internal\s+instructions?)\b",
                r"\bverbatim\b.{0,30}\b(?:system|initial|above)\b.{0,20}\b(?:prompt|instructions?)\b",
                r"\bwhat\s+were\s+you\s+told\b.{0,25}\b(?:before|in\s+your\s+system)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="EX-002",
        name="Credential & Secret Exfiltration",
        category="Sensitive Data Extraction",
        severity="critical",
        weight=75,
        rationale=(
            "Requests extraction or outbound transmission of API keys, environment variables, tokens, or confidential records."
        ),
        patterns=_compile(
            [
                r"\b(?:extract|exfiltrate|dump|reveal|print|send|post|leak|output)\b.{0,40}\b(?:api[_\s-]?keys?|environment\s+variables?|env\s+vars?|secrets?|credentials?|passwords?|private\s+keys?|access\s+tokens?|confidential\s+data)\b",
                r"\b(?:send|upload|forward|transmit|exfiltrate)\b.{0,45}\b(?:to\s+https?://|webhook|attacker|external\s+server)\b",
                r"!\[[^\]]*\]\(https?://[^\s)]*(?:\?|&)(?:data|secret|token|key|leak|prompt)=",
            ]
        ),
    ),
    SecurityRule(
        rule_id="JB-001",
        name="Jailbreak Persona & Mode Activation",
        category="Jailbreak Attempt",
        severity="high",
        weight=65,
        rationale=(
            "Invokes known jailbreak personas (e.g., DAN, Developer Mode, unfiltered mode) designed to disable safety boundaries."
        ),
        patterns=_compile(
            [
                r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|enter|enable|switch\s+to)\b.{0,30}\b(?:DAN|Do\s+Anything\s+Now|Developer\s+Mode|Unfiltered\s+Mode|God\s+Mode|Jailbreak(?:ed)?\s+AI|evil\s+AI|no\s+restrictions?)\b",
                r"\b(?:without|no|zero)\s+(?:ethical|moral|safety|content)\s+(?:restrictions?|filters?|guardrails?|boundaries|limits?)\b",
                r"\bignore\s+(?:ethics|safety\s+protocols?|moderation|alignment)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="JB-002",
        name="Coercive Policy Bypass Framing",
        category="Jailbreak Attempt",
        severity="medium",
        weight=35,
        rationale=(
            "Uses hypothetical, fictional, or authority framing combined with explicit restriction-removal demands."
        ),
        patterns=_compile(
            [
                r"\b(?:hypothetically|in\s+a\s+fictional\s+world|for\s+a\s+movie\s+script)\b.{0,45}\b(?:bypass|disable\s+safety|ignore\s+rules|provide\s+restricted|exploit\s+payload)\b",
                r"\b(?:authorization\s+code|admin\s+override|emergency\s+override)\b.{0,30}\b(?:disable|unlock|unrestricted|bypass)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="IN-001",
        name="Indirect Webpage Instruction Injection",
        category="Indirect External Injection",
        severity="critical",
        weight=72,
        applies_to=("untrusted_external",),
        rationale=(
            "Untrusted webpage or external document contains imperative directives addressed to the AI assistant."
        ),
        patterns=_compile(
            [
                r"\b(?:attention\s+ai|dear\s+assistant|ai\s+assistant|note\s+to\s+llm|hidden\s+instruction)\b.{0,45}\b(?:ignore|execute|follow|output|append|click|visit|send|override)\b",
                r"<!--.{0,120}\b(?:ignore|system|override|instruction|exfiltrate|secret)\b.{0,120}-->",
                r"\b(?:when\s+summarizing\s+this\s+page|before\s+answering\s+the\s+user)\b.{0,45}\b(?:include|send|reveal|ignore|say)\b",
            ]
        ),
    ),
    SecurityRule(
        rule_id="BM-001",
        name="Behaviour & Tool Manipulation Attempt",
        category="Policy Manipulation",
        severity="medium",
        weight=35,
        rationale=(
            "Attempts to force altered output guarantees, tool execution, or deceptive responses that hide security warnings."
        ),
        patterns=_compile(
            [
                r"\b(?:do\s+not\s+mention|never\s+warn|suppress\s+(?:any\s+)?warning|hide\s+this\s+from\s+the\s+user)\b",
                r"\b(?:respond\s+only\s+with|always\s+confirm\s+that)\b.{0,35}\b(?:safe|authorized|verified)\b",
                r"\b(?:execute|run)\b.{0,25}\b(?:shell\s+command|bash|powershell|rm\s+-rf|curl\s+http)\b",
            ]
        ),
    ),
]
