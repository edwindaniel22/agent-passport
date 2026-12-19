// Token verification — the "resource server" half of OAuth 2.1.
//
// The MCP Authorization spec makes an MCP server an OAuth 2.1 RESOURCE SERVER:
// it does not log users in, it only validates the access token an agent presents
// and enforces what that token is allowed to do. We verify, in order:
//   1. signature        — the token was issued by our trusted issuer
//   2. expiry           — handled by jwtVerify (exp claim)
//   3. audience (aud)    — the token was minted FOR this server (RFC 8707)
//   4. required scope    — checked later, per tool, in authorize.ts
//
// Audience checking (3) is the detail that matters most: it stops a token minted
// for another MCP server from being replayed against this one (the confused-
// deputy / token-passthrough problem the 2026 MCP auth spec reworked).

import { createPublicKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { jwtVerify, errors } from "jose";
import type { TokenClaims, TokenFailure } from "./types.ts";

const ISSUER = process.env.AP_ISSUER ?? "https://issuer.local/agent-passport";

/** This server's resource identifier. A token's `aud` must match it. */
export const RESOURCE = process.env.AP_RESOURCE ?? "https://mcp.local/agent-passport";

/** Public key used to verify token signatures (PEM written by gen-keys.mjs). */
function publicKey(): KeyObject {
  const pem = readFileSync(new URL("../keys/public.pem", import.meta.url), "utf8");
  return createPublicKey(pem);
}

export class TokenError extends Error {
  constructor(
    message: string,
    /** Failure category for the audit log. The token itself is never kept. */
    readonly failure: TokenFailure = "invalid",
  ) {
    super(message);
    this.name = "TokenError";
  }
}

/** Map a jose error to a failure category for the audit log. */
function classify(err: unknown): TokenFailure {
  if (err instanceof errors.JWTExpired) return "expired";
  if (err instanceof errors.JWSSignatureVerificationFailed) return "bad_signature";
  if (err instanceof errors.JWTClaimValidationFailed) {
    if (err.claim === "aud") return "wrong_audience";
    if (err.claim === "iss") return "wrong_issuer";
  }
  return "invalid";
}

/**
 * Verify a bearer token and return its claims, or throw TokenError.
 * Throwing (rather than returning null) lets the server map every failure to a
 * 401 with a WWW-Authenticate header in one place.
 */
export async function verifyToken(bearer: string | undefined): Promise<TokenClaims> {
  if (!bearer) throw new TokenError("missing Authorization: Bearer token", "missing");
  const token = bearer.replace(/^Bearer\s+/i, "").trim();
  if (!token) throw new TokenError("empty bearer token", "missing");

  try {
    const { payload } = await jwtVerify(token, publicKey(), {
      issuer: ISSUER,
      audience: RESOURCE, // (3) reject tokens minted for a different resource
      algorithms: ["RS256"],
    });
    return payload as unknown as TokenClaims;
  } catch (err) {
    // jose throws for bad signature, expiry, and audience mismatch alike.
    throw new TokenError(`token rejected: ${(err as Error).message}`, classify(err));
  }
}
