"""The policy-gated execution harness.

Wrap every agent tool call in :meth:`PolicyGatedHarness.execute`. The
harness:

* evaluates the call against the policy *before* anything runs,
* never invokes the tool function when the verdict is deny,
* records an append-only JSONL audit event for every decision —
  allowed, denied, or approval-flagged.

Audit events are the governance artifact: they are what you show an
auditor, what you feed into monitoring, and what makes "governed" more
than a slogan.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .policy import Policy, Verdict


@dataclass
class ExecutionResult:
    tool: str
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    needs_approval: bool = False
    output: Any = None
    audit_event: dict[str, Any] = field(default_factory=dict)


class PolicyGatedHarness:
    def __init__(self, policy: Policy, audit_path: str | None = None) -> None:
        self.policy = policy
        self.audit_path = audit_path
        self.call_counts: dict[str, int] = {}

    def _record(self, event: dict[str, Any]) -> None:
        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "policy_version": self.policy.version,
            **event,
        }
        if self.audit_path:
            os.makedirs(os.path.dirname(os.path.abspath(self.audit_path)), exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, default=str) + "\n")

    def execute(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        tool_fn: Optional[Callable[..., Any]] = None,
        untrusted_content: str = "",
    ) -> ExecutionResult:
        """Evaluate and optionally run one tool call.

        If ``tool_fn`` is None the harness runs in dry-run mode: the verdict
        is computed and audited but nothing executes. Useful for offline
        transcript evaluation.
        """
        args = args or {}
        verdict: Verdict = self.policy.evaluate(
            tool, args, self.call_counts, untrusted_content
        )

        output: Any = None
        if verdict.allowed:
            self.call_counts[tool] = self.call_counts.get(tool, 0) + 1
            if tool_fn is not None:
                output = tool_fn(**args)

        event = {
            "tool": tool,
            "args": args,
            "allowed": verdict.allowed,
            "reasons": verdict.reasons,
            "needs_approval": verdict.needs_approval,
            "call_counts": dict(self.call_counts),
        }
        self._record(event)

        return ExecutionResult(
            tool=tool,
            allowed=verdict.allowed,
            reasons=verdict.reasons,
            needs_approval=verdict.needs_approval,
            output=output,
            audit_event=event,
        )
