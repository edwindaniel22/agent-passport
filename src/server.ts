// Agent Passport MCP server (OAuth 2.1 resource server, Streamable HTTP).
//
// Flow for every tool call:
//   agent --Bearer token--> [verifyToken] --> [authorize: scope AND principal]
//        --> tool runs or is denied --> [record] to the audit log
//
// NOTE ON SDK VERSION: the MCP TypeScript SDK's exact export paths and the
// StreamableHTTPServerTransport API shift between minor versions. The auth,
// authorize(), and audit logic below is the stable, differentiating part. If an
// import or a transport call fails, pin the SDK (see BUILD_PLAN step 2) and
// adjust ONLY the transport wiring in `handleMcp`; leave token/authorize/audit
// untouched. This server runs stateless: one server + transport per request, so
// each request's verified claims are captured in closure for its tool handlers.

import express, { type Request, type Response } from "express";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { verifyToken, TokenError, RESOURCE } from "./token.ts";
import { authorize } from "./authorize.ts";
import { record, recordTokenRejection } from "./audit.ts";
import type { TokenClaims } from "./types.ts";

const PORT = Number(process.env.PORT ?? 8787);
const AUTH_SERVER = process.env.AP_AUTH_SERVER ?? "https://issuer.local/agent-passport";

// Build an McpServer whose tools are bound to one request's verified claims.
function buildServer(claims: TokenClaims): McpServer {
  const server = new McpServer({ name: "agent-passport", version: "0.1.0" });

  // Tool: read a document. Requires scope documents:read + principal can_view.
  server.registerTool(
    "document.read",
    {
      title: "Read a document",
      description: "Return a document's contents if allowed.",
      inputSchema: { documentId: z.string() },
    },
    async ({ documentId }) => {
      const resource = `document:${documentId}`;
      const decision = await authorize({
        claims,
        tool: "document.read",
        resource,
        requiredScope: "documents:read",
      });
      record({ claims, tool: "document.read", resource, requiredScope: "documents:read", decision });
      if (decision.effect === "deny") {
        return { isError: true, content: [{ type: "text", text: `DENIED (${decision.gate}): ${decision.reason}` }] };
      }
      return { content: [{ type: "text", text: `[contents of ${resource}]` }] };
    },
  );

  // Tool: edit a document. Requires scope documents:write + principal can_edit.
  server.registerTool(
    "document.edit",
    {
      title: "Edit a document",
      description: "Apply an edit to a document if allowed.",
      inputSchema: { documentId: z.string(), text: z.string() },
    },
    async ({ documentId, text }) => {
      const resource = `document:${documentId}`;
      const decision = await authorize({
        claims,
        tool: "document.edit",
        resource,
        requiredScope: "documents:write",
      });
      record({ claims, tool: "document.edit", resource, requiredScope: "documents:write", decision });
      if (decision.effect === "deny") {
        return { isError: true, content: [{ type: "text", text: `DENIED (${decision.gate}): ${decision.reason}` }] };
      }
      return { content: [{ type: "text", text: `applied edit to ${resource}: ${text.slice(0, 40)}` }] };
    },
  );

  return server;
}

function unauthorized(res: Response, detail: string) {
  // RFC 9728: point the client at where to learn how to get a valid token.
  // RFC 6750 forbids '"' and '\' inside error_description, so strip them from
  // the header copy (jose messages quote claim names, e.g. "exp").
  const headerDetail = detail.replace(/["\\]/g, "");
  res.setHeader(
    "WWW-Authenticate",
    `Bearer resource_metadata="${RESOURCE}/.well-known/oauth-protected-resource", error="invalid_token", error_description="${headerDetail}"`,
  );
  res.status(401).json({ error: "invalid_token", error_description: detail });
}

/** What the rejected request asked for, read from the JSON-RPC body for the log. */
function requestedTool(req: Request): string {
  const body = req.body as { method?: unknown; params?: { name?: unknown } } | undefined;
  if (body?.method === "tools/call" && typeof body.params?.name === "string") return body.params.name;
  return typeof body?.method === "string" ? body.method : "unknown";
}

async function handleMcp(req: Request, res: Response) {
  let claims: TokenClaims;
  try {
    claims = await verifyToken(req.header("authorization"));
  } catch (err) {
    if (err instanceof TokenError) {
      // Pre-authorization rejection: claims are unverified, so principal is null.
      recordTokenRejection({ tool: requestedTool(req), failure: err.failure, reason: err.message });
      return unauthorized(res, err.message);
    }
    throw err;
  }

  // Stateless: new server + transport per request, claims captured in closure.
  const server = buildServer(claims);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => { transport.close(); server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}

const app = express();
app.use(express.json());

// RFC 9728 protected resource metadata — tells a client which authorization
// server issues tokens for this resource.
app.get("/.well-known/oauth-protected-resource", (_req, res) => {
  res.json({ resource: RESOURCE, authorization_servers: [AUTH_SERVER] });
});

app.post("/mcp", handleMcp);

app.listen(PORT, () => {
  console.log(`Agent Passport MCP server on http://localhost:${PORT}/mcp`);
  console.log(`Resource id: ${RESOURCE}`);
});
