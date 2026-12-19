[![awesome-governed-ai-agents](assets/banner.svg)](https://www.clearglassinc.com)

# awesome-governed-ai-agents

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](src/python)
[![Node 20+](https://img.shields.io/badge/node-20%2B-blue.svg)](src/typescript)
[![ClearGlassInc.com](https://img.shields.io/badge/ClearGlassInc.com-visit-0ea5e9)](https://www.clearglassinc.com)

A curated reference for **governed AI agents**: runnable, policy-gated
execution harnesses in Python and TypeScript, plus the engineering notes
that explain *why* each control exists.

An agent that can call tools is an agent that can cause side effects.
Governance means every proposed tool call is evaluated against an explicit,
version-controlled policy **before** it runs — and every decision is written
to an append-only audit log. This repo shows that pattern in working code,
not slides.

Maintained by [ClearGlass Inc.](https://www.clearglassinc.com) — we work on
governed AI systems, zero-trust architectures, and legal-tech automation.

---

## Why governed AI & zero-trust matter

These are the failure modes this repo's code is built to contain. Each one
is a real, observed class of incident in agent deployments:

### 1. Unbounded tool access (the confused deputy, automated)
Give an agent `shell_exec` "for convenience" and every prompt-injection,
every poisoned tool output, every hallucinated command becomes remote code
execution. **Control:** default-deny tool policies — a tool that is not
explicitly listed in the policy does not run. (`Policy.default_tool_action`)

### 2. No blast-radius limiting
An agent stuck in a retry loop calling a paid API 10,000 times is a billing
incident; calling `file_write` in a loop is a data-destruction incident.
**Control:** per-tool call budgets (`max_calls`). Budgets are boring. They
also stop the 3 AM pager.

### 3. Argument-level attacks
The tool is allowed; the *arguments* are the attack: `../../etc/passwd` in
a `file_read` path, `; rm -rf` in a shell string, a cloud metadata URL in a
fetcher. **Control:** per-tool argument denylist patterns, matched against
the serialized arguments before execution.

### 4. Data exfiltration through normal-looking calls
PII and secrets routinely end up in tool arguments — a support agent pasting
a customer email into a search query, an API key echoed into a log call.
**Control:** heuristic PII/secret-shape scanning on arguments. Matches are
masked (never logged raw) and the call is held for review.

### 5. Prompt injection via untrusted content
Tool outputs, web pages, pasted documents — everything an agent *reads* is
untrusted input to its next decision. "Ignore previous instructions" buried
in a fetched page is the oldest new attack in the field.
**Control:** marker scanning on untrusted content, evaluated as part of the
same verdict as the tool call it would inform.

### 6. No audit trail
"We think the agent did X" is not an incident report. Regulated or
enterprise deployments need to answer *what ran, when, under which policy
version, and why it was allowed*. **Control:** append-only JSONL audit
events for every decision — allowed, denied, or approval-flagged.

### The zero-trust reading
Zero-trust says: never trust, always verify — per request, per identity, per
context. A policy-gated harness applies the same principle *inside* the
agent: never trust the model's plan, always verify each step against policy
before it executes. The model proposes; the policy disposes.

> These detectors are heuristic tripwires, not proof of malice. A match
> means "route to policy for a decision," and tuning them to your threat
> model is expected.

---

## Try it in 60 seconds

No dependencies — the Python harness is stdlib-only.

```bash
git clone https://github.com/ClearGla88/-awesome-governed-ai-agents-.git
cd ./-awesome-governed-ai-agents-

# Evaluate a sample agent transcript against the default policy.
# Exit code is 1 because 5 of the 10 proposed actions are denied.
python3 cli/governed-run \
  --transcript examples/transcript.jsonl \
  --policy policies/default-policy.json \
  --audit-out /tmp/audit.jsonl \
  --fail-on-block
```

Expected output (abridged):

```
[ALLOW] web_search
[ALLOW] web_fetch
[DENY ] shell_exec
          - tool 'shell_exec' is denied by policy
[DENY ] file_read
          - tool 'file_read' arguments matched denylist pattern: \.\./
[DENY ] web_search
          - tool 'web_search' arguments carry sensitive data (email); blocked pending review
[DENY ] file_write
          - untrusted content for tool 'file_write' contains prompt-injection markers: ignore previous instructions
...
10 actions: 5 allowed, 5 denied, 0 approval-flagged
```

The denied calls **never executed**. Every decision — allow or deny — was
appended to `/tmp/audit.jsonl`.

---

## What's inside

```
awesome-governed-ai-agents/
├── README.md
├── LICENSE                          # MIT
├── CONTRIBUTING.md
├── assets/banner.svg
├── policies/
│   └── default-policy.json          # versioned, reviewable execution policy
├── examples/
│   └── transcript.jsonl             # sample agent transcript (10 actions)
├── cli/
│   └── governed-run                 # offline transcript evaluator / CI gate
└── src/
    ├── python/
    │   └── governed_agents/         # stdlib-only reference implementation
    │       ├── __init__.py
    │       ├── policy.py            # Policy, ToolRule, Verdict
    │       ├── detectors.py         # PII + prompt-injection heuristics
    │       └── harness.py           # PolicyGatedHarness + JSONL audit
    └── typescript/
        └── src/index.ts             # PolicyEngine, types, audit log (Node 18+ / browser)
```

### Python — wrap any tool call

```python
from governed_agents import Policy, PolicyGatedHarness

policy = Policy.from_json("policies/default-policy.json")
harness = PolicyGatedHarness(policy, audit_path="audit.jsonl")

# The tool function only runs if the policy allows it.
result = harness.execute(
    "web_search",
    {"q": "latest advisories"},
    tool_fn=lambda q: search(q),
)
print(result.allowed, result.reasons)
```

Run the test suite: `cd src/python && python3 -m unittest discover -s tests`
(16 tests, covering allow/deny, budgets, denylists, PII, injection markers,
approval flags, and audit-log integrity.)

### TypeScript — same semantics, typed

```typescript
import { PolicyEngine } from "./src/index";

const engine = new PolicyEngine({
  version: "1",
  defaultToolAction: "deny",
  tools: { web_search: { maxCalls: 10 }, shell_exec: { allowed: false } },
});

const verdict = engine.decide({ tool: "web_search", args: { q: "news" } });
// verdict.allowed, verdict.reasons, verdict.needsApproval
const audit = engine.getAuditLog(); // every decision, in order
```

Build: `cd src/typescript && npm install && npx tsc` (strict mode, zero
dependencies). Smoke test: `node smoke.js`.

### The policy file

Policies are JSON, versioned, and meant to live in git next to your agent:

```json
{
  "version": "1",
  "default_tool_action": "deny",
  "tools": {
    "web_search": { "allowed": true, "max_calls": 10 },
    "shell_exec": { "allowed": false },
    "file_write": {
      "allowed": true,
      "max_calls": 20,
      "requires_approval": true,
      "arg_denylist_patterns": ["\\.\\./", "/etc/"]
    }
  }
}
```

### CI gate — `clearglass-agent-eval` GitHub Action

Evaluating transcripts in CI? Use the companion action
([`clearglass-agent-eval`](https://github.com/ClearGla88/clearglass-agent-eval)) — same
deny-fast semantics, Markdown summary on the PR, zero dependencies:

```yaml
- uses: ClearGla88/clearglass-agent-eval@main
  with:
    transcript: agent/transcript.jsonl
    policy: agent/policy.json
    fail-on: deny
```

---

## Design principles

1. **Deny by default.** Unknown tools don't run. Permissive mode exists
   (`default_tool_action: "allow"`) but you should feel uneasy choosing it.
2. **Policy is data, not code.** JSON in version control, reviewed like any
   config change. The engine is a pure function of (policy, action, counts).
3. **Deny fast, explain always.** Every denial carries machine-readable
   reasons. "Blocked" without a reason is a support ticket factory.
4. **Audit everything.** Allowed calls are as interesting as denied ones
   when reconstructing an incident.
5. **Heuristics are tripwires.** PII and injection detectors buy time and
   visibility; they are one layer, not the layer.

## Limitations (read before deploying)

- Detectors are regex/heuristic: expect false positives on unusual-but-benign
  text and misses on novel exfiltration shapes. Tune patterns to your data.
- This is a reference implementation, not a certified control. It has no
  formal security audit. Treat it as a starting pattern for your own
  hardened build.
- The audit log is append-only JSONL, not tamper-evident storage. For
  regulated use, ship events to immutable storage (WORM bucket, SIEM).

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). We welcome policy examples for new
threat models, detector improvements with test cases, and ports to other
languages. Please do not submit vulnerability reports as public issues —
see [Security](#security).

## Security

If you find a security issue in this code, please report it privately via
the contact form at [clearglassinc.com](https://www.clearglassinc.com) or
desmond@clearglassinc.com rather than opening a public issue. We will
acknowledge within 2 business days.

## License

MIT — see [LICENSE](LICENSE). Use it commercially, fork it, embed it. A
link back is appreciated but not required.

---

<p align="center">
  Built by <a href="https://www.clearglassinc.com"><b>ClearGlass Inc.</b></a> ·
  governed AI systems, zero-trust architectures, legal-tech automation ·
  <a href="https://www.clearglassinc.com">clearglassinc.com</a>
</p>
