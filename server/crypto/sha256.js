// TEMPORARY — replace with our own SHA-256 before submission.
// Keep the same name and return type, so nothing else has to change.
import { createHash } from "node:crypto";

// Uint8Array in → 32-byte Uint8Array out
export const sha256 = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());
