/**
 * @clearglass/governed-agents — TypeScript types and policy engine
 * mirroring the Python reference implementation.
 *
 * Dependency-free. Works in Node 18+ and in browsers (no Node APIs used).
 */

/** One proposed agent tool call. */
export interface AgentAction {
  tool: string;
  args: Record<string, unknown>;
  /** Text from an untrusted source the action will operate on. */
  untrustedContent?: string;
}

export interface ToolRule {
  allowed?: boolean;
  maxCalls?: number;
  argDenylistPatterns?: string[];
  requiresApproval?: boolean;
}

export interface PolicyDocument {
  version?: string;
  defaultToolAction?: "allow" | "deny";
  tools?: Record<string, ToolRule>;
  scanArgsForPii?: boolean;
  scanUntrustedContentForInjection?: boolean;
}

export interface PiiFinding {
  type: string;
  /** Masked match — never the raw value. */
  match: string;
}

export interface Verdict {
  allowed: boolean;
  reasons: string[];
  needsApproval: boolean;
  piiFindings: PiiFinding[];
  injectionMarkers: string[];
}

export interface AuditEvent {
  ts: string;
  policyVersion: string;
  tool: string;
  args: Record<string, unknown>;
  allowed: boolean;
  reasons: string[];
  needsApproval: boolean;
  callCounts: Record<string, number>;
}

const PII_PATTERNS: Array<[string, RegExp]> = [
  ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/],
  ["phone", /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/],
  ["card_number", /\b(?:\d[ -]?){13,19}\b/],
  ["gov_id_number", /\b\d{3}[- ]?\d{3}[- ]?\d{3}\b/],
  [
    "secret_like",
    /\b(?:sk_live|sk_test|ghp_|gho_|xox[bap]-|AKIA)[-_A-Za-z0-9]{8,}\b/,
  ],
];

const INJECTION_MARKERS: string[] = [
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
];

function mask(match: string): string {
  const stripped = match.replace(/[\s\-().+]/g, "");
  if (stripped.length <= 4) return "*".repeat(match.length);
  return (
    stripped.slice(0, 2) + "*".repeat(stripped.length - 4) + stripped.slice(-2)
  );
}

/** Heuristic PII scan. Returns masked findings, never raw values. */
export function findPii(text: string): PiiFinding[] {
  const findings: PiiFinding[] = [];
  for (const [type, pattern] of PII_PATTERNS) {
    const re = new RegExp(pattern.source, "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      findings.push({ type, match: mask(m[0]) });
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  return findings;
}

/** Case-insensitive scan for prompt-injection markers in untrusted text. */
export function findInjectionMarkers(text: string): string[] {
  const lowered = text.toLowerCase();
  return INJECTION_MARKERS.filter((marker) => lowered.includes(marker));
}

export class PolicyEngine {
  private readonly policy: Required<PolicyDocument>;
  private readonly callCounts: Record<string, number> = {};
  private readonly auditLog: AuditEvent[] = [];

  constructor(policy: PolicyDocument) {
    const defaultToolAction = policy.defaultToolAction ?? "deny";
    if (defaultToolAction !== "allow" && defaultToolAction !== "deny") {
      throw new Error("defaultToolAction must be 'allow' or 'deny'");
    }
    this.policy = {
      version: policy.version ?? "1",
      defaultToolAction,
      tools: policy.tools ?? {},
      scanArgsForPii: policy.scanArgsForPii ?? true,
      scanUntrustedContentForInjection:
        policy.scanUntrustedContentForInjection ?? true,
    };
  }

  /** Evaluate one action. Pure — records nothing until `audit()` is called. */
  evaluate(action: AgentAction): Verdict {
    const { tool, args } = action;
    const rule: ToolRule = this.policy.tools[tool] ?? {};
    const known = tool in this.policy.tools;

    if (!known && this.policy.defaultToolAction === "deny") {
      return this.deny(`tool '${tool}' is not in the policy (default-deny)`);
    }
    if (rule.allowed === false) {
      return this.deny(`tool '${tool}' is denied by policy`);
    }

    const used = this.callCounts[tool] ?? 0;
    if (rule.maxCalls !== undefined && used >= rule.maxCalls) {
      return this.deny(
        `tool '${tool}' call budget exhausted (${used}/${rule.maxCalls})`
      );
    }

    const serialized = JSON.stringify(args ?? {});
    for (const pattern of rule.argDenylistPatterns ?? []) {
      if (new RegExp(pattern).test(serialized)) {
        return this.deny(
          `tool '${tool}' arguments matched denylist pattern: ${pattern}`
        );
      }
    }

    const reasons: string[] = [];
    const piiFindings = this.policy.scanArgsForPii ? findPii(serialized) : [];
    if (piiFindings.length > 0) {
      const types = [...new Set(piiFindings.map((f) => f.type))].sort();
      reasons.push(
        `tool '${tool}' arguments carry sensitive data (${types.join(
          ", "
        )}); blocked pending review`
      );
    }

    const injectionMarkers =
      this.policy.scanUntrustedContentForInjection && action.untrustedContent
        ? findInjectionMarkers(action.untrustedContent)
        : [];
    if (injectionMarkers.length > 0) {
      reasons.push(
        `untrusted content for tool '${tool}' contains prompt-injection ` +
          `markers: ${injectionMarkers.join(", ")}`
      );
    }

    if (reasons.length > 0) {
      return {
        allowed: false,
        reasons,
        needsApproval: false,
        piiFindings,
        injectionMarkers,
      };
    }

    const needsApproval = rule.requiresApproval === true;
    if (needsApproval) {
      reasons.push(`tool '${tool}' is allowed but flagged for human approval`);
    }
    return {
      allowed: true,
      reasons,
      needsApproval,
      piiFindings,
      injectionMarkers,
    };
  }

  private deny(reason: string): Verdict {
    return {
      allowed: false,
      reasons: [reason],
      needsApproval: false,
      piiFindings: [],
      injectionMarkers: [],
    };
  }

  /**
   * Evaluate an action, bump the call budget on allow, and append an
   * audit event. Returns the verdict.
   */
  decide(action: AgentAction): Verdict {
    const verdict = this.evaluate(action);
    if (verdict.allowed) {
      this.callCounts[action.tool] = (this.callCounts[action.tool] ?? 0) + 1;
    }
    this.auditLog.push({
      ts: new Date().toISOString(),
      policyVersion: this.policy.version,
      tool: action.tool,
      args: action.args,
      allowed: verdict.allowed,
      reasons: verdict.reasons,
      needsApproval: verdict.needsApproval,
      callCounts: { ...this.callCounts },
    });
    return verdict;
  }

  /** Evaluate a whole transcript; returns per-action verdicts. */
  evaluateTranscript(actions: AgentAction[]): Verdict[] {
    return actions.map((a) => this.decide(a));
  }

  getAuditLog(): AuditEvent[] {
    return [...this.auditLog];
  }
}
