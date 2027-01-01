// SHA-256 (FIPS 180-4), written from scratch.
//
// The message is padded to a multiple of 64 bytes. Each 64-byte block then
// scrambles ("compresses") a state of eight 32-bit numbers. The state after
// the last block is the hash.
//
// `| 0` and `>>> 0` keep every number at 32 bits, as the standard requires.

// The first 32 bits of the fractional part of x^(1/power), worked out with
// whole numbers only: floor(x^(1/power) * 2^32) mod 2^32.
const rootFraction = (x, power) => {
  const target = BigInt(x) << BigInt(32 * power);
  let low = 0n;
  let high = 1n << 40n;
  while (high - low > 1n) {
    const middle = (low + high) >> 1n;
    if (middle ** BigInt(power) <= target) low = middle;
    else high = middle;
  }
  return Number(low & 0xffffffffn);
};

const firstPrimes = (count) => {
  const primes = [];
  for (let n = 2; primes.length < count; n++) {
    if (primes.every((p) => n % p !== 0)) primes.push(n);
  }
  return primes;
};

// The constants come from square and cube roots of primes, so everyone can
// check that nobody hid a weakness in them.
const PRIMES = firstPrimes(64);
const INITIAL_STATE = Uint32Array.from(PRIMES.slice(0, 8), (p) => rootFraction(p, 2));
const K = Uint32Array.from(PRIMES, (p) => rootFraction(p, 3));

export const initialState = () => INITIAL_STATE.slice();

// Mix one block into `state` (8 numbers, changed in place). `w` has room for
// 64 numbers; the caller fills the first 16 with the block.
export const compress = (state, w) => {
  // Stretch the 16 words of the block to 64
  for (let i = 16; i < 64; i++) {
    const a = w[i - 15];
    const b = w[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  let a = state[0] | 0;
  let b = state[1] | 0;
  let c = state[2] | 0;
  let d = state[3] | 0;
  let e = state[4] | 0;
  let f = state[5] | 0;
  let g = state[6] | 0;
  let h = state[7] | 0;

  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const choose = (e & f) ^ (~e & g); // each bit of e picks a bit of f or g
    const t1 = (h + S1 + choose + K[i] + w[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const majority = (a & b) ^ (a & c) ^ (b & c); // the value most of a, b, c have
    const t2 = (S0 + majority) | 0;
    h = g;
    g = f;
    f = e;
    e = (d + t1) | 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) | 0;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
};

// Eight 32-bit numbers → 32 bytes, most significant byte first
export const stateToBytes = (state) => {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, state[i]);
  return out;
};

// Uint8Array in → 32-byte Uint8Array out
export const sha256 = (bytes) => {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("sha256: expected a Uint8Array");

  // Padding: a 1 bit, zeros, then the message length in bits (8 bytes)
  const padded = new Uint8Array(Math.ceil((bytes.length + 9) / 64) * 64);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(padded.length - 8, BigInt(bytes.length) * 8n);

  const state = initialState();
  const w = new Uint32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
    compress(state, w);
  }
  return stateToBytes(state);
};
