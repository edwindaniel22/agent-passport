// Shared types for Agent Passport.

/**
 * Claims we expect inside a verified agent access token.
 *
 * The delegation shape follows OAuth Token Exchange (RFC 8693): the token's
 * `sub` is the AGENT, and the `act` (actor) claim names the human PRINCIPAL the
 * agent is acting for. That lets the resource server reason about both "who is
 * calling" (the agent) and "on whose behalf" (the principal) from one token.
 */
export interface TokenClaims {
  /** The agent's own identity, e.g. "agent:roadmap-assistant". */
  sub: string;
  /** Space-delimited OAuth scopes, e.g. "documents:read documents:write". */
  scope: string;
  /** Audience: MUST be this MCP server's resource identifier (RFC 8707). */
  aud: string | string[];
  /** Expiry (seconds since epoch); verified by the JWT library. */
  exp: number;
  /** Actor claim (RFC 8693): the principal the agent acts for. */
  act?: { sub: string };
  /** Issuer. */
  iss?: string;
}

export type AuthzEffect = "allow" | "deny";

export interface AuthzDecision {
  effect: AuthzEffect;
  /** Which gate decided it: "scope" (token), "principal" (OpenFGA), or null on allow. */
  gate: "scope" | "principal" | null;
  reason: string;
}

/** Why a bearer token was rejected before authorize() ran. */
export type TokenFailure =
  | "missing"
  | "expired"
  | "bad_signature"
  | "wrong_audience"
  | "wrong_issuer"
  | "invalid";

export interface AuditEntry {
  ts: string;
  /** null when the token failed verification: its claims cannot be trusted. */
  agent: string | null;
  principal: string | null;
  tool: string;
  resource: string | null;
  requiredScope: string | null;
  effect: AuthzEffect;
  /** "token" marks a pre-authorization rejection (401) at the token layer. */
  gate: "token" | "scope" | "principal" | null;
  /** Set only on gate "token": the failure category, never the token itself. */
  failure?: TokenFailure;
  reason: string;
}
