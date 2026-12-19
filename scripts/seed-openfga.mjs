// Seed a local OpenFGA instance: create a store, write the model from
// model/model.fga, and write the demo tuples. Prints the store id and model id
// to put in your .env (FGA_STORE_ID, FGA_MODEL_ID).
//
// Prereq: a local OpenFGA server, e.g.
//   docker run -p 8080:8080 openfga/openfga run
//
// NOTE: the syntax-transformer export name has changed across versions. If the
// import below fails, check the installed version's API (it exposes a
// DSL -> JSON transform), or seed with the `fga` CLI instead (see BUILD_PLAN).

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { OpenFgaClient } from "@openfga/sdk";
import { transformer } from "@openfga/syntax-transformer";

const apiUrl = process.env.FGA_API_URL ?? "http://localhost:8080";
const dsl = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "model", "model.fga"), "utf8");

// Compile the DSL to the JSON model the API accepts.
const model = transformer.transformDSLToJSONObject(dsl);

const tuples = [
  { user: "user:alice", relation: "owner", object: "document:roadmap" },
  { user: "user:bob", relation: "viewer", object: "document:roadmap" },
];

async function main() {
  const root = new OpenFgaClient({ apiUrl });

  const store = await root.createStore({ name: "agent-passport" });
  const storeId = store.id;

  const client = new OpenFgaClient({ apiUrl, storeId });
  const written = await client.writeAuthorizationModel(model);
  const modelId = written.authorization_model_id;

  await client.write({ writes: tuples }, { authorizationModelId: modelId });

  console.log("OpenFGA seeded.");
  console.log(`FGA_STORE_ID=${storeId}`);
  console.log(`FGA_MODEL_ID=${modelId}`);
  console.log("Add those two lines to your .env, then start the server.");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
