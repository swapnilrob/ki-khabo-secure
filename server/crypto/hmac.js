// HMAC-SHA256 (RFC 2104), written from scratch.
//
//   HMAC(key, message) = H( (key ⊕ opad) ‖ H( (key ⊕ ipad) ‖ message ) )
//
// Why two hashes: with a plain H(key ‖ message), an attacker who sees one
// hash can add text to the end and work out the new hash without the key
// (length extension). The outer hash stops that.
import { sha256 } from "./sha256.js";

const BLOCK_LENGTH = 64;

// The key, made exactly one block long, XORed with the two fixed patterns
export const hmacPads = (key) => {
  if (!(key instanceof Uint8Array)) throw new TypeError("hmac: the key must be a Uint8Array");
  const block = new Uint8Array(BLOCK_LENGTH);
  block.set(key.length > BLOCK_LENGTH ? sha256(key) : key);
  return { inner: block.map((b) => b ^ 0x36), outer: block.map((b) => b ^ 0x5c) };
};

const join = (a, b) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
};

// (key bytes, message bytes) → 32-byte Uint8Array
export const hmacSha256 = (key, bytes) => {
  const { inner, outer } = hmacPads(key);
  return sha256(join(outer, sha256(join(inner, bytes))));
};

// Compare two secrets without stopping at the first difference. With ===, the
// time taken would tell an attacker how many bytes they already have right.
export const equalBytes = (a, b) => {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
};
