// Mint scoped test tokens for the demo. In a real deployment an OAuth 2.1
// authorization server issues these; here we mint them locally with the test
// private key so the resource server has something real to verify.
//
// Profiles (the whole demo turns on these three):
//   a        agent:roadmap-assistant, acts for BOB,  scope read + write
//            -> scope lets it try to edit, but bob can only view  => DENIED (principal)
//   b        agent:summarizer,        acts for ALICE, scope read only
//            -> alice can edit, but the token is not scoped to write => DENIED (scope)
//   expired  like (b) but already expired => rejected at the token layer (401)
//
// CLI:  node scripts/mint-token.mjs a    (prints a token)
// Also exported as mint(profile) for scripts/demo.mjs.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { SignJWT, importPKCS8 } from "jose";

const ISSUER = process.env.AP_ISSUER ?? "https://issuer.local/agent-passport";
const RESOURCE = process.env.AP_RESOURCE ?? "https://mcp.local/agent-passport";

const PROFILES = {
  a: { sub: "agent:roadmap-assistant", principal: "user:bob", scope: "documents:read documents:write", ttl: 300 },
  b: { sub: "agent:summarizer", principal: "user:alice", scope: "documents:read", ttl: 300 },
  expired: { sub: "agent:summarizer", principal: "user:alice", scope: "documents:read", ttl: -60 },
};

async function privateKey() {
  const pem = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "keys", "private.pem"), "utf8");
  return importPKCS8(pem, "RS256");
}

export async function mint(profileName) {
  const p = PROFILES[profileName];
  if (!p) throw new Error(`unknown profile: ${profileName} (use a | b | expired)`);
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ scope: p.scope, act: { sub: p.principal } })
    .setProtectedHeader({ alg: "RS256", typ: "at+jwt" })
    .setIssuer(ISSUER)
    .setSubject(p.sub)
    .setAudience(RESOURCE) // RFC 8707: bind the token to THIS resource server
    .setIssuedAt(now)
    .setExpirationTime(now + p.ttl)
    .sign(await privateKey());
}

// CLI
if (import.meta.url === `file://${process.argv[1]}`) {
  const profile = process.argv[2] ?? "a";
  console.log(await mint(profile));
}
