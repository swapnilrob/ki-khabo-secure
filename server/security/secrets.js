import * as rsa from "../crypto/rsa.js";

// Secrets that live in server/.env, never in the database.
// `npm run keys:setup` creates them.

let masterKey = null;
let indexKey = null;
let tagKey = null;

const missing = (name) =>
  new Error(`${name} is missing or invalid in server/.env. Run "npm run keys:setup" once to create it.`);

// Master RSA key — wraps every user's private key
export const getMasterKey = () => {
  if (!masterKey) {
    const bytes = new Uint8Array(Buffer.from(process.env.MASTER_RSA_KEY || "", "base64"));
    if (bytes.length !== rsa.RSA_BITS / 8) throw missing("MASTER_RSA_KEY");
    try {
      masterKey = rsa.importPrivateKey(bytes);
    } catch {
      throw missing("MASTER_RSA_KEY");
    }
  }
  return masterKey;
};

// 32 bytes written as hex
const hmacKey = (name) => {
  const hex = process.env[name] || "";
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw missing(name);
  return new Uint8Array(Buffer.from(hex, "hex"));
};

// HMAC key of the blind indexes
export const getIndexKey = () => (indexKey ??= hmacKey("INDEX_HMAC_KEY"));

// HMAC key of the integrity tags (integrity.js)
export const getTagKey = () => (tagKey ??= hmacKey("TAG_HMAC_KEY"));
