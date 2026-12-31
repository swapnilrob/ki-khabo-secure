// TEMPORARY — replace with our own HMAC-based generator before submission.
// Keep the same name and return type, so nothing else has to change.
import { randomBytes as nodeRandomBytes } from "node:crypto";

// n random bytes as a Uint8Array
export const randomBytes = (n) => new Uint8Array(nodeRandomBytes(n));
