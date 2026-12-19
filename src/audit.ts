// Append-only audit log. Every authorization decision is recorded, allow or
// deny, so an agent's actions are attributable after the fact. Auditability is
// part of the control plane, not an afterthought: a denied call is as important
// to log as an allowed one.

import { appendFileSync } from "node:fs";
import type { AuditEntry, AuthzDecision, TokenClaims, TokenFailure } from "./types.ts";

const AUDIT_PATH = new URL("../audit.log", import.meta.url);

export function record(args: {
  claims: TokenClaims;
  tool: string;
  resource: string;
  requiredScope: string;
  decision: AuthzDecision;
}): AuditEntry {
  const { claims, tool, resource, requiredScope, decision } = args;
  const entry: AuditEntry = {
    ts: new Date().toISOString(),
    agent: claims.sub,
    principal: claims.act?.sub ?? null,
    tool,
    resource,
    requiredScope,
    effect: decision.effect,
    gate: decision.gate,
    reason: decision.reason,
  };
  return append(entry);
}

/**
 * Record a request rejected at the token layer (401), before authorize() ran.
 * agent and principal are null because the token failed verification, so its
 * claims are unverified and cannot be attributed. Only the failure category and
 * the verifier's message are logged, never the raw token.
 */
export function recordTokenRejection(args: {
  tool: string;
  failure: TokenFailure;
  reason: string;
}): AuditEntry {
  return append({
    ts: new Date().toISOString(),
    agent: null,
    principal: null,
    tool: args.tool,
    resource: null,
    requiredScope: null,
    effect: "deny",
    gate: "token",
    failure: args.failure,
    reason: args.reason,
  });
}

function append(entry: AuditEntry): AuditEntry {
  // One JSON object per line (JSONL): easy to tail, grep, and replay.
  appendFileSync(AUDIT_PATH, JSON.stringify(entry) + "\n");
  return entry;
}
