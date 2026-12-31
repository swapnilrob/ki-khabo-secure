import { hmacSha256 } from "../crypto/hmac.js";
import { getIndexKey } from "./secrets.js";

// Encrypting the same email twice gives two different ciphertexts, so the
// database can't search for one. A blind index is a keyed fingerprint stored
// next to it: equal values give equal fingerprints, but without the key
// nobody can turn one back into the email or test guesses against it.
export const blindIndex = (field, value) => {
  const message = new TextEncoder().encode(`${field}|${value}`);
  return Buffer.from(hmacSha256(getIndexKey(), message)).toString("hex");
};
