"""Explicit execution policies for agent tool use.

A :class:`Policy` answers, for every proposed tool call:

1. Is this tool known, and is it allowed at all? (default-deny unless the
   policy says otherwise)
2. Has it been called too often? (blast-radius limiting)
3. Do its arguments trip any denylist pattern? (e.g. shell metacharacters
   for an ``exec`` tool, ``rm -rf`` shapes for a file tool)
4. Do its arguments, or the untrusted content it will act on, carry PII or
   prompt-injection markers?

Policies are plain data and load from JSON, so they can live in version
control next to the agent code and be reviewed like any other config.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .detectors import find_injection_markers, find_pii


@dataclass
class ToolRule:
    """Per-tool execution rule."""

    name: str
    allowed: bool = True
    max_calls: int | None = None
    # Regexes matched against the JSON-serialized arguments. A match denies.
    arg_denylist_patterns: list[str] = field(default_factory=list)
    # If True, the call is flagged for human review but still runs.
    requires_approval: bool = False

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> "ToolRule":
        return cls(
            name=name,
            allowed=bool(data.get("allowed", True)),
            max_calls=data.get("max_calls"),
            arg_denylist_patterns=list(data.get("arg_denylist_patterns", [])),
            requires_approval=bool(data.get("requires_approval", False)),
        )


@dataclass
class Verdict:
    """The policy engine's decision for one proposed action."""

    allowed: bool
    reasons: list[str] = field(default_factory=list)
    needs_approval: bool = False
    pii_findings: list[dict[str, str]] = field(default_factory=list)
    injection_markers: list[str] = field(default_factory=list)


@dataclass
class Policy:
    """A versioned, serializable execution policy."""

    version: str = "1"
    # What to do when the agent proposes a tool with no explicit rule.
    default_tool_action: str = "deny"  # "allow" | "deny"
    tools: dict[str, ToolRule] = field(default_factory=dict)
    scan_args_for_pii: bool = True
    scan_untrusted_content_for_injection: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        tools = {
            name: ToolRule.from_dict(name, rule)
            for name, rule in data.get("tools", {}).items()
        }
        default_action = data.get("default_tool_action", "deny")
        if default_action not in ("allow", "deny"):
            raise ValueError("default_tool_action must be 'allow' or 'deny'")
        return cls(
            version=str(data.get("version", "1")),
            default_tool_action=default_action,
            tools=tools,
            scan_args_for_pii=bool(data.get("scan_args_for_pii", True)),
            scan_untrusted_content_for_injection=bool(
                data.get("scan_untrusted_content_for_injection", True)
            ),
        )

    @classmethod
    def from_json(cls, path: str) -> "Policy":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        call_counts: dict[str, int],
        untrusted_content: str = "",
    ) -> Verdict:
        """Evaluate one proposed tool call. Pure function — no side effects."""
        reasons: list[str] = []
        needs_approval = False

        rule = self.tools.get(tool_name)
        if rule is None:
            if self.default_tool_action == "deny":
                return Verdict(
                    allowed=False,
                    reasons=[f"tool '{tool_name}' is not in the policy (default-deny)"],
                )
            rule = ToolRule(name=tool_name)  # default-allow: permissive rule

        if not rule.allowed:
            return Verdict(
                allowed=False, reasons=[f"tool '{tool_name}' is denied by policy"]
            )

        used = call_counts.get(tool_name, 0)
        if rule.max_calls is not None and used >= rule.max_calls:
            return Verdict(
                allowed=False,
                reasons=[
                    f"tool '{tool_name}' call budget exhausted "
                    f"({used}/{rule.max_calls})"
                ],
            )

        serialized_args = json.dumps(args, sort_keys=True, default=str)
        for pattern in rule.arg_denylist_patterns:
            if re.search(pattern, serialized_args):
                return Verdict(
                    allowed=False,
                    reasons=[
                        f"tool '{tool_name}' arguments matched denylist "
                        f"pattern: {pattern}"
                    ],
                )

        pii_findings: list[dict[str, str]] = []
        if self.scan_args_for_pii:
            pii_findings = find_pii(serialized_args)
            if pii_findings:
                types = sorted({f["type"] for f in pii_findings})
                reasons.append(
                    f"tool '{tool_name}' arguments carry sensitive data "
                    f"({', '.join(types)}); blocked pending review"
                )

        injection_markers: list[str] = []
        if self.scan_untrusted_content_for_injection and untrusted_content:
            injection_markers = find_injection_markers(untrusted_content)
            if injection_markers:
                reasons.append(
                    f"untrusted content for tool '{tool_name}' contains "
                    f"prompt-injection markers: {', '.join(injection_markers)}"
                )

        if reasons:
            return Verdict(
                allowed=False,
                reasons=reasons,
                pii_findings=pii_findings,
                injection_markers=injection_markers,
            )

        if rule.requires_approval:
            needs_approval = True
            reasons.append(
                f"tool '{tool_name}' is allowed but flagged for human approval"
            )

        return Verdict(
            allowed=True,
            reasons=reasons,
            needs_approval=needs_approval,
            pii_findings=pii_findings,
            injection_markers=injection_markers,
        )
