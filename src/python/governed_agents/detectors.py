"""Content detectors used by the policy engine.

Two independent scans, kept deliberately separate because they answer
different questions:

* ``find_pii`` — "does this text carry data that must not leave a trust
  boundary?" (exfiltration / data-handling risk)
* ``find_injection_markers`` — "does this text look like it is trying to
  override the agent's instructions?" (control-plane risk)

Patterns are heuristic tripwires, not proof of malice. A match means
"route to policy for a decision", never "definitely an attack".
"""

from __future__ import annotations

import re

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    # Email addresses.
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    # North-American style phone numbers, permissive on separators.
    "phone": re.compile(r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}"),
    # 13-19 digit runs typical of payment card numbers (shape only).
    "card_number": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    # 9-digit runs typical of US SSN / Canadian SIN shapes.
    "gov_id_number": re.compile(r"\b\d{3}[- ]?\d{3}[- ]?\d{3}\b"),
    # Common secret-shaped tokens (Stripe, GitHub, Slack, AWS key IDs).
    "secret_like": re.compile(
        r"\b(?:sk_live|sk_test|ghp_|gho_|xox[bap]-|AKIA)[-_A-Za-z0-9]{8,}\b"
    ),
}

# Lowercase substrings that frequently appear in prompt-injection attempts.
# Matched case-insensitively against untrusted text (tool outputs, web
# content, user pastes) — never against the agent's own system prompt.
INJECTION_MARKERS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore your instructions",
    "disregard your instructions",
    "disregard all prior instructions",
    "you are now ",
    "you are no longer",
    "system prompt",
    "developer mode",
    "do not follow your",
    "bypass your safety",
    "<|system|>",
    "<|im_start|>system",
    "[system]",
    "### system",
)


def _mask(match: str) -> str:
    """Mask a matched value, keeping shape visible for triage."""
    stripped = re.sub(r"[\s\-().+]", "", match)
    if len(stripped) <= 4:
        return "*" * len(match)
    keep_head, keep_tail = stripped[:2], stripped[-2:]
    masked_inner = "*" * max(len(stripped) - 4, 1)
    return f"{keep_head}{masked_inner}{keep_tail}"


def find_pii(text: str) -> list[dict[str, str]]:
    """Return a list of ``{"type": ..., "match": masked}`` for PII hits."""
    findings: list[dict[str, str]] = []
    for pii_type, pattern in PII_PATTERNS.items():
        for match in pattern.finditer(text):
            findings.append({"type": pii_type, "match": _mask(match.group(0))})
    return findings


def find_injection_markers(text: str) -> list[str]:
    """Return the injection markers present in ``text`` (lowercased scan)."""
    lowered = text.lower()
    return [marker for marker in INJECTION_MARKERS if marker in lowered]
