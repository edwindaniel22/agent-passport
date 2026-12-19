// Generate a test RS256 keypair for signing/verifying demo tokens.
// Writes keys/private.pem and keys/public.pem. These are TEST keys for local
// development only and are gitignored. Never commit real key material.

import { generateKeyPairSync } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const keysDir = join(dirname(fileURLToPath(import.meta.url)), "..", "keys");
mkdirSync(keysDir, { recursive: true });

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });

writeFileSync(join(keysDir, "private.pem"), privateKey.export({ type: "pkcs8", format: "pem" }));
writeFileSync(join(keysDir, "public.pem"), publicKey.export({ type: "spki", format: "pem" }));

console.log("Wrote keys/private.pem and keys/public.pem (test keys, gitignored).");
