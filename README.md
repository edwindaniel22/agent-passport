# Agent Passport

A runtime control plane for AI agents. An agent presents a scoped, short-lived OAuth 2.1 token to an MCP server, and every tool call is authorized against a relationship-based OpenFGA policy. The agent is capped at the **intersection** of its token scope (what it was delegated) and its principal's actual permissions (what the human can do). Every decision, allow or deny, is logged.

This is a thin end-to-end slice of both halves of the agent control plane in one system: **identity** (who the agent is and what it was granted) and **fine-grained authorization** (what it may do, on whose behalf).

## The idea in one line

An agent may perform an action only if its token is scoped for it **and** its principal is allowed to do it on that specific resource. Scope caps the agent at or below what it was delegated. The principal caps the agent at or below what the human can do. Neither alone is enough.

## How a call flows

```
agent ──Bearer token──▶ MCP server (OAuth 2.1 resource server)
                         │
                         ├─ verify token: signature, expiry, audience   [identity]
                         │        └─ bad/expired/wrong-audience ▶ 401 + WWW-Authenticate
                         │                                         + audit.log (gate "token")
                         │
                         ├─ authorize():
                         │     gate 1  token scoped for this action?     [identity]
                         │     gate 2  principal allowed on resource?    [OpenFGA]
                         │        └─ either fails ▶ deny
                         │
                         ├─ tool runs (allow)  or  denial returned
                         └─ record decision ▶ audit.log (append-only JSONL)
```

## What it demonstrates

Two humans and one document seed the demo. Alice owns `document:roadmap` (she can edit). Bob is a viewer (he can only read). Two agent tokens then produce the two halves of least privilege:

| Scenario | Token | Principal | Action | Result | Why |
| --- | --- | --- | --- | --- | --- |
| 1 | scoped read + write | bob (viewer) | edit | **DENIED (principal)** | the agent is scoped to write, but its principal cannot edit, so the agent is capped below its own scope |
| 2 | scoped read only | alice (owner) | edit | **DENIED (scope)** | the principal can edit, but the token was not delegated write, so the principal caps the agent |
| 3 | scoped read only | alice | read | **ALLOWED** | scope and principal both permit |
| 4 | expired | alice | edit | **401** | rejected at the token layer before authorization runs, and logged with gate `token` |

## Mapping to the standards

| Spec | Where it shows up |
| --- | --- |
| MCP Authorization (2026-07-28) | the MCP server is an OAuth 2.1 **resource server**: it validates presented tokens and enforces scope per tool, and it does not log users in. The pinned SDK (1.32.3) negotiates protocol version 2025-11-25 on the wire. The resource server rules this project uses are the same in both revisions. |
| OAuth 2.1 | bearer access tokens, scope-based access, short-lived tokens; dynamic client registration and refresh tokens are deferred to v2 |
| RFC 9728 (Protected Resource Metadata) | `GET /.well-known/oauth-protected-resource` advertises the authorization server; `401` responses carry `WWW-Authenticate` with `resource_metadata` and `error="invalid_token"` |
| RFC 8707 (Resource Indicators) | tokens are audience-bound (`aud` = this server's resource id) and the server rejects tokens minted for a different resource, which closes the token-passthrough / confused-deputy gap the MCP spec forbids |
| RFC 8693 (Token Exchange) | delegation is modeled with the actor claim: token `sub` is the agent, `act.sub` is the principal it acts for |
| Google Zanzibar / OpenFGA | the principal check is relationship-based access control: `can_edit` / `can_view` resolved over `owner` ▸ `editor` ▸ `viewer` |

## Quickstart

```bash
npm install
npm run keys                       # generate test RS256 keys (gitignored)

docker run -p 8080:8080 openfga/openfga run   # a local OpenFGA (or the native binary: openfga run)
npm run seed                       # create store, write model + tuples; prints ids

# put the printed FGA_STORE_ID and FGA_MODEL_ID in a .env file
# (npm run server loads it with Node's --env-file), then:
npm run server                     # terminal 1: MCP endpoint at POST http://localhost:8787/mcp
npm run demo                       # terminal 2: runs the four scenarios
cat audit.log                      # the recorded decisions
```

## Project layout

```
model/model.fga        authorization model (document owner/editor/viewer)
model/tuples.yaml       demo relationship data + assertions
src/token.ts            OAuth 2.1 token verification (signature, expiry, audience)
src/authorize.ts        the seam: scope AND principal intersection
src/audit.ts            append-only JSONL audit log
src/server.ts           MCP server: POST /mcp (Streamable HTTP) + GET /.well-known/oauth-protected-resource
src/types.ts            token claims, decision, and audit entry types
scripts/gen-keys.mjs    generate the local RS256 test keypair into keys/
scripts/mint-token.mjs  mint the scoped demo tokens
scripts/seed-openfga.mjs seed a local OpenFGA
scripts/demo.mjs        the four end-to-end scenarios
keys/                   local test keys (gitignored)
```

## Design decisions

- **The agent intersection lives in the application layer, not in one OpenFGA model.** OpenFGA resolves object to relation to user, so expressing "this agent's principal may touch this object" as a single model relation is awkward. Composing two cheap checks (scope, then principal) in `authorize()` keeps the token and the policy as two things that can be reasoned about on their own, and makes the decision auditable. This is the same choice, and the same reasoning, as the [fga-docs-agents](https://github.com/edwindaniel22/fga-docs-agents) project, whose authorization model this reuses.
- **Audience-bound tokens.** The server checks that a token's `aud` names this resource. Without it, a token issued for one MCP server could be replayed against another.
- **Pre-authorization rejections are audited too.** A 401 at the token layer writes a `gate: "token"` deny entry with the failure category (`expired`, `bad_signature`, `wrong_audience`, `wrong_issuer`, `missing`, `invalid`). `agent` and `principal` are null because the token failed verification, so its claims cannot be trusted. The raw token is never written to the log.
- **Stateless server.** One MCP server and transport are built per request so each request's verified claims flow into its tool handlers in closure scope.

## Deferred to v2

- Dynamic client registration (RFC 7591) and refresh-token rotation.
- Discovery of the authorization server and a real token endpoint (the demo mints tokens locally with a test key).
- Serving protected resource metadata at the exact RFC 9728 path derived from a resolvable resource URL. The demo uses a logical resource id (`https://mcp.local/agent-passport`) and serves metadata at the root well-known path.
- Collapsing the agent intersection into a single OpenFGA model with contextual tuples, as an alternative to the app-layer composition.

## Credit

The authorization model is adapted from [fga-docs-agents](https://github.com/edwindaniel22/fga-docs-agents). Agent Passport adds the identity and token layer and enforces the intersection at runtime on live MCP tool calls.
