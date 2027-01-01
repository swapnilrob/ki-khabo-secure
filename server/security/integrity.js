import { hmacSha256 } from "../crypto/hmac.js";
import { getTagKey } from "./secrets.js";

// Integrity tags. Encryption hides a value but doesn't prove who wrote it:
// public keys are in the database, so someone with access to it could encrypt
// a fake value and put it there. Every record therefore carries a tag:
//
//   secureTag = HMAC-SHA256(TAG_HMAC_KEY, model name, record id, all of `secure`)
//
// The key is only in server/.env. Without it, nobody can make a valid tag for
// a value that was changed, removed, added or copied from another record.
// Not detected: putting back a complete older version of the same record.

export const TAG = "secureTag"; // the field it is stored in

// JSON keeps the parts apart, and sorting makes the order of groups irrelevant
const message = (model, id, secure) => {
  const values = Object.keys(secure || {}).filter((g) => secure[g]).sort().map((g) => [g, String(secure[g])]);
  return new TextEncoder().encode(JSON.stringify([model, String(id), values]));
};

export const makeTag = (model, id, secure) =>
  Buffer.from(hmacSha256(getTagKey(), message(model, id, secure))).toString("hex");

// Compares every character, so the time taken doesn't show how many were right
export const isTagValid = (model, id, secure, tag) => {
  const expected = makeTag(model, id, secure);
  const actual = String(tag ?? "");
  let different = actual.length ^ expected.length;
  for (let i = 0; i < expected.length; i++) different |= expected.charCodeAt(i) ^ (actual.charCodeAt(i) || 0);
  return different === 0;
};

export class IntegrityError extends Error {
  constructor(message) {
    super(message);
    this.name = "IntegrityError";
  }
}
