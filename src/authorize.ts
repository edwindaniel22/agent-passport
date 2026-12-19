// authorize() — THE SEAM. This is the heart of Agent Passport.
//
// An agent may perform an action only if BOTH hold:
//   (1) its TOKEN is scoped for that action            -> identity / OAuth
//   (2) its PRINCIPAL is allowed to do it on the target -> authorization / OpenFGA
//
// The decision is the INTERSECTION of the two. Scope caps the agent at or below
// what it was delegated; the principal caps the agent at or below what the human
// can do. Neither alone is enough. This is the fga-docs-agents thesis, now
// enforced at runtime on a real MCP tool call through a real scoped token.

import { OpenFgaClient } from "@openfga/sdk";
import type { AuthzDecision, TokenClaims } from "./types.ts";

const fga = new OpenFgaClient({
  apiUrl: process.env.FGA_API_URL ?? "http://localhost:8080",
  storeId: process.env.FGA_STORE_ID ?? "",
  authorizationModelId: process.env.FGA_MODEL_ID, // optional; latest if unset
});

/** Map an MCP tool to the OpenFGA relation it requires. */
function toolToRelation(tool: string): "can_view" | "can_edit" {
  switch (tool) {
    case "document.read":
      return "can_view";
    case "document.edit":
      return "can_edit";
    default:
      throw new Error(`unknown tool: ${tool}`);
  }
}

export interface AuthorizeInput {
  claims: TokenClaims;
  tool: string; // e.g. "document.edit"
  resource: string; // e.g. "document:roadmap"
  requiredScope: string; // e.g. "documents:write"
}

export async function authorize(input: AuthorizeInput): Promise<AuthzDecision> {
  const { claims, tool, resource, requiredScope } = input;

  // ---- Gate 1: token scope (identity) -------------------------------------
  const scopes = (claims.scope ?? "").split(/\s+/).filter(Boolean);
  if (!scopes.includes(requiredScope)) {
    return {
      effect: "deny",
      gate: "scope",
      reason: `token for ${claims.sub} is not scoped for ${requiredScope}`,
    };
  }

  // ---- Gate 2: principal permission (authorization) -----------------------
  const principal = claims.act?.sub;
  if (!principal) {
    return {
      effect: "deny",
      gate: "principal",
      reason: `token has no act.sub (no principal to act for)`,
    };
  }

  const relation = toolToRelation(tool);
  const { allowed } = await fga.check({
    user: `user:${principal.replace(/^user:/, "")}`,
    relation,
    object: resource,
  });

  if (!allowed) {
    return {
      effect: "deny",
      gate: "principal",
      reason: `principal ${principal} lacks ${relation} on ${resource}`,
    };
  }

  // ---- Intersection satisfied --------------------------------------------
  return { effect: "allow", gate: null, reason: "scope and principal both permit" };
}
