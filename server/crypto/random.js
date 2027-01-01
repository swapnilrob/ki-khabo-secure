// Random generator HMAC_DRBG (NIST SP 800-90A), written from scratch.
//
// An algorithm can't create randomness, only stretch it: the same seed always
// gives the same output. So the seed comes from the operating system, which
// collects it from hardware. That is the only thing taken from Node's crypto.
import { randomFillSync } from "node:crypto";
import { hmacSha256 } from "./hmac.js";

const SEED_LENGTH = 48; // 32 bytes of entropy + a 16-byte nonce
const MAX_REQUEST = 65536; // most bytes the standard allows per request
const RESEED_AFTER = 1000; // requests before mixing in a fresh seed

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};

export class HmacDrbg {
  #key = new Uint8Array(32);
  #value = new Uint8Array(32).fill(1);

  constructor(seed) {
    this.reseed(seed);
  }

  // Replace the secret state. Run after every request too, so somebody who
  // reads the memory later can't work out numbers given out earlier.
  #update(data = new Uint8Array(0)) {
    this.#key = hmacSha256(this.#key, concat(this.#value, new Uint8Array([0]), data));
    this.#value = hmacSha256(this.#key, this.#value);
    if (data.length === 0) return;
    this.#key = hmacSha256(this.#key, concat(this.#value, new Uint8Array([1]), data));
    this.#value = hmacSha256(this.#key, this.#value);
  }

  reseed(seed) {
    this.#update(seed);
  }

  generate(length) {
    const out = new Uint8Array(length);
    for (let offset = 0; offset < length; offset += 32) {
      this.#value = hmacSha256(this.#key, this.#value);
      out.set(this.#value.subarray(0, Math.min(32, length - offset)), offset);
    }
    this.#update();
    return out;
  }
}

const systemSeed = () => randomFillSync(new Uint8Array(SEED_LENGTH));

// Each worker thread loads this file again, so each has its own seed
const generator = new HmacDrbg(systemSeed());
let requests = 0;

// n random bytes as a Uint8Array
export const randomBytes = (n) => {
  if (!Number.isInteger(n) || n < 0) throw new RangeError("randomBytes: n must be a whole number");
  const out = new Uint8Array(n);
  for (let offset = 0; offset < n; offset += MAX_REQUEST) {
    if (++requests > RESEED_AFTER) {
      generator.reseed(systemSeed());
      requests = 1;
    }
    out.set(generator.generate(Math.min(MAX_REQUEST, n - offset)), offset);
  }
  return out;
};
