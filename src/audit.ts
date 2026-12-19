// Append-only audit log. Every authorization decision is recorded, allow or
// deny, so an agent's actions are attributable after the fact. Auditability is
// part of the control plane, not an afterthought: a denied call is as important
// to log as an allowed one.

import { appendFileSync } from "node:fs";
import type { AuditEntry, AuthzDecision, TokenClaims } from "./types.ts";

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
  // One JSON object per line (JSONL): easy to tail, grep, and replay.
  appendFileSync(AUDIT_PATH, JSON.stringify(entry) + "\n");
  return entry;
}
