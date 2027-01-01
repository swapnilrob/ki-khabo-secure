// PBKDF2-HMAC-SHA256 (RFC 8018), written from scratch.
//
// Turns a password into a hash slowly on purpose: HMAC is repeated
// `iterations` times, so every guess costs an attacker the same work.
import { compress, initialState, stateToBytes } from "./sha256.js";
import { hmacPads, hmacSha256 } from "./hmac.js";

const HASH_LENGTH = 32;

const loadWords = (w, bytes) => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  for (let i = 0; i < bytes.length / 4; i++) w[i] = view.getUint32(i * 4);
};

// An HMAC that is only ever given 32-byte messages. The blocks that depend on
// the key alone are hashed once and reused, which halves the work per round.
// Both hashes then need one block: 32 bytes of message and the padding for a
// total length of 64 + 32 bytes (768 bits).
const makeFastHmac = (key) => {
  const { inner, outer } = hmacPads(key);
  const w = new Uint32Array(64);
  const afterPad = (pad) => {
    const state = initialState();
    loadWords(w, pad);
    compress(state, w);
    return state;
  };
  const innerState = afterPad(inner);
  const outerState = afterPad(outer);
  const state = new Uint32Array(8);

  const hashBlock = (start, words) => {
    w.set(words);
    w[8] = 0x80000000;
    w.fill(0, 9, 15);
    w[15] = 768;
    state.set(start);
    compress(state, w);
  };
  // Replaces the eight words of u with HMAC(key, u)
  return (u) => {
    hashBlock(innerState, u);
    hashBlock(outerState, state);
    u.set(state);
  };
};

export const pbkdf2 = (password, salt, iterations, length = HASH_LENGTH) => {
  if (!Number.isInteger(iterations) || iterations < 1) throw new RangeError("pbkdf2: iterations must be at least 1");
  const hmac = makeFastHmac(password);
  const out = new Uint8Array(length);

  for (let block = 1; (block - 1) * HASH_LENGTH < length; block++) {
    // U1 = HMAC(password, salt ‖ block number), U2 = HMAC(password, U1), …
    const first = new Uint8Array(salt.length + 4);
    first.set(salt);
    new DataView(first.buffer).setUint32(salt.length, block);
    const u = new Uint32Array(8);
    loadWords(u, hmacSha256(password, first));

    // The result is U1 ⊕ U2 ⊕ … ⊕ Un
    const t = u.slice();
    for (let i = 1; i < iterations; i++) {
      hmac(u);
      for (let j = 0; j < 8; j++) t[j] ^= u[j];
    }
    const offset = (block - 1) * HASH_LENGTH;
    out.set(stateToBytes(t).subarray(0, Math.min(HASH_LENGTH, length - offset)), offset);
  }
  return out;
};
