"""governed_agents — reference implementation of policy-gated AI agent execution.

This package demonstrates the core engineering pattern behind governed AI
agents: every tool call an agent wants to make is evaluated against an
explicit policy *before* it executes. Denied calls never run, and every
decision is written to an append-only audit log.

It is intentionally dependency-free (stdlib only) so it can be vendored
into any Python project or CI pipeline.
"""

from .detectors import find_injection_markers, find_pii
from .harness import ExecutionResult, PolicyGatedHarness
from .policy import Policy, ToolRule, Verdict

__all__ = [
    "ExecutionResult",
    "Policy",
    "PolicyGatedHarness",
    "ToolRule",
    "Verdict",
    "find_injection_markers",
    "find_pii",
]

__version__ = "0.1.0"
