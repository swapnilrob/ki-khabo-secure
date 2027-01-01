// Creates the secrets the security layer needs and adds them to server/.env:
//   MASTER_RSA_KEY   wraps every user's private key
//   INDEX_HMAC_KEY   key of the email / trade licence search index
//   TAG_HMAC_KEY     key of the integrity tags
//   JWT_SECRET       signs login tokens, and protects login codes
//
//   cd server && npm run keys:setup
//
// Existing values are never replaced: without the original master key, data
// that is already encrypted can't be read again.
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import * as rsa from "../crypto/rsa.js";
import { randomBytes } from "../crypto/random.js";

const envPath = fileURLToPath(new URL("../.env", import.meta.url));
const current = fs.existsSync(envPath) ? fs.readFileSync(envPath, "utf8") : "";
const values = dotenv.parse(current);

const make = {
  MASTER_RSA_KEY: () => Buffer.from(rsa.exportPrivateKey(rsa.generateKeyPair())).toString("base64"),
  INDEX_HMAC_KEY: () => Buffer.from(randomBytes(32)).toString("hex"),
  TAG_HMAC_KEY: () => Buffer.from(randomBytes(32)).toString("hex"),
  JWT_SECRET: () => Buffer.from(randomBytes(32)).toString("hex"),
};

const added = [];
let next = current;
for (const [name, create] of Object.entries(make)) {
  if (values[name]) {
    console.log(`✔ ${name} already exists — kept`);
    continue;
  }
  next = next.replace(new RegExp(`^${name}=.*(\\r?\\n|$)`, "m"), ""); // drop an empty line for it
  if (next && !next.endsWith("\n")) next += "\n";
  next += `${name}=${create()}\n`;
  added.push(name);
}

if (added.length) {
  fs.writeFileSync(envPath, next);
  console.log(`✅ Added to server/.env: ${added.join(", ")}`);
  console.log("⚠️  Keep a private backup of server/.env. If MASTER_RSA_KEY is lost, the encrypted data is lost too.");
}
