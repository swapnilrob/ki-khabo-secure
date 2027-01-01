import * as rsa from "../crypto/rsa.js";
import { hmacSha256 } from "../crypto/hmac.js";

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

// Key for one kind of login secret ("access token", "login code", …), made
// from JWT_SECRET. Each purpose gets its own key, so a value made for one can
// never be passed off as another.
export const getAuthKey = (purpose) => {
  const secret = process.env.JWT_SECRET || "";
  if (!secret) throw missing("JWT_SECRET");
  const utf8 = new TextEncoder();
  return hmacSha256(utf8.encode(secret), utf8.encode(`ki-khabo|${purpose}`));
};
