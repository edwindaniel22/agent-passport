// End-to-end demo. Start the server first (npm run server) in another terminal,
// with OpenFGA seeded and .env set. Then: npm run demo
//
// It runs the four scenarios through a REAL MCP client over HTTP, each with a
// different token, and prints the allow/deny outcome:
//
//   1. Agent A (acts for bob, scope read+write) edits roadmap  -> DENIED (principal)
//        the token is scoped to write, but bob can only view
//   2. Agent B (acts for alice, scope read-only) edits roadmap -> DENIED (scope)
//        alice can edit, but the token is not scoped to write
//   3. Agent B reads roadmap                                   -> ALLOWED
//   4. Expired token edits roadmap                             -> 401 at the token layer
//
// Scenarios 1 and 2 are the two halves of least privilege: the agent is capped
// below its principal (1) and the principal caps the agent (2).

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { mint } from "./mint-token.mjs";

const URL_MCP = new URL(process.env.AP_URL ?? "http://localhost:8787/mcp");

async function call(label, token, tool, args) {
  const transport = new StreamableHTTPClientTransport(URL_MCP, {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const client = new Client({ name: "demo", version: "0.1.0" });
  try {
    await client.connect(transport);
    const res = await client.callTool({ name: tool, arguments: args });
    const text = res.content?.map((c) => c.text).join(" ") ?? "";
    console.log(`\n${label}\n  -> ${res.isError ? text : "ALLOWED: " + text}`);
  } catch (err) {
    console.log(`\n${label}\n  -> REJECTED at transport: ${err.message}`);
  } finally {
    await client.close().catch(() => {});
  }
}

async function main() {
  const a = await mint("a");
  const b = await mint("b");
  const expired = await mint("expired");

  await call("1. Agent A edits roadmap (scoped to write, but principal bob is viewer)", a, "document.edit", { documentId: "roadmap", text: "new plan" });
  await call("2. Agent B edits roadmap (principal alice can edit, but token is read-only)", b, "document.edit", { documentId: "roadmap", text: "new plan" });
  await call("3. Agent B reads roadmap (scope and principal both permit)", b, "document.read", { documentId: "roadmap" });
  await call("4. Expired token edits roadmap", expired, "document.edit", { documentId: "roadmap", text: "new plan" });

  console.log("\nSee audit.log for the recorded decisions.");
}

main();
