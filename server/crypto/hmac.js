// TEMPORARY — replace with our own HMAC-SHA256 before submission.
// Keep the same name and return type, so nothing else has to change.
import { createHmac } from "node:crypto";

// (key bytes, message bytes) → 32-byte Uint8Array
export const hmacSha256 = (key, bytes) =>
  new Uint8Array(createHmac("sha256", key).update(bytes).digest());
