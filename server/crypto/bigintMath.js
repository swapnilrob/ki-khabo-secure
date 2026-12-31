// Modular arithmetic on BigInt, written from scratch.
// Shared by RSA (rsa.js, primes.js) and ECC (secp256k1).

// a mod m, always in the range 0 … m-1.
// JavaScript's % keeps the sign of a (-7n % 5n is -2n), so we fix negatives.
export const mod = (a, m) => {
  const r = a % m;
  return r < 0n ? r + m : r;
};

// base^exponent mod m — square-and-multiply.
export const modPow = (base, exponent, m) => {
  if (m <= 0n) throw new RangeError("modPow: modulus must be positive");
  if (exponent < 0n) throw new RangeError("modPow: exponent must not be negative");
  let result = 1n % m; // 0 when m is 1
  let b = mod(base, m);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m; // this bit is 1 → multiply
    b = (b * b) % m; // move to the next bit → square
    e >>= 1n;
  }
  return result;
};

// Greatest common divisor — Euclidean algorithm.
export const gcd = (a, b) => {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y > 0n) [x, y] = [y, x % y];
  return x;
};

// The x for which (a * x) mod m = 1 — extended Euclidean algorithm.
export const modInverse = (a, m) => {
  if (m <= 1n) throw new RangeError("modInverse: modulus must be greater than 1");
  let [oldR, r] = [mod(a, m), m];
  let [oldX, x] = [1n, 0n];
  while (r > 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldX, x] = [x, oldX - q * x];
  }
  if (oldR !== 1n) throw new Error("modInverse: no inverse exists (gcd is not 1)");
  return mod(oldX, m);
};

// How many bits n needs, e.g. bitLength(255n) = 8.
export const bitLength = (n) => (n === 0n ? 0 : n.toString(2).length);

// Bytes → number, most significant byte first.
export const bytesToBigInt = (bytes) => {
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex === "" ? 0n : BigInt(`0x${hex}`);
};

// Number → exactly `length` bytes, padded with zeros on the left.
export const bigIntToBytes = (n, length) => {
  if (n < 0n) throw new RangeError("bigIntToBytes: number must not be negative");
  const hex = n.toString(16).padStart(length * 2, "0");
  if (hex.length > length * 2) throw new RangeError("bigIntToBytes: number does not fit");
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};
