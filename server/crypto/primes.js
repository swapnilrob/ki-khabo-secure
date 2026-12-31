// Prime numbers for RSA, written from scratch.
import { modPow, bytesToBigInt, bitLength } from "./bigintMath.js";
import { randomBytes } from "./random.js";

// Every prime below `limit` — Sieve of Eratosthenes.
const sieve = (limit) => {
  const composite = new Uint8Array(limit);
  const primes = [];
  for (let i = 2; i < limit; i++) {
    if (composite[i]) continue;
    primes.push(BigInt(i));
    for (let j = i * i; j < limit; j += i) composite[j] = 1;
  }
  return primes;
};
const SMALL_PRIMES = sieve(2000);

// Random number with at most `bits` bits.
export const randomBits = (bits) => {
  const byteCount = Math.ceil(bits / 8);
  const extraBits = BigInt(byteCount * 8 - bits);
  return bytesToBigInt(randomBytes(byteCount)) >> extraBits;
};

// Random number from min to max, both included. Values that are too big are
// thrown away and drawn again: using % instead would favour small numbers.
export const randomBetween = (min, max) => {
  if (max < min) throw new RangeError("randomBetween: max is smaller than min");
  const range = max - min;
  const bits = bitLength(range);
  if (bits === 0) return min;
  for (;;) {
    const r = randomBits(bits);
    if (r <= range) return min + r;
  }
};

// Miller–Rabin primality test.
// false = definitely not prime. true = prime, except with a chance of at most
// 1 in 4^rounds (about 1 in a trillion for 20 rounds).
export const isProbablePrime = (n, rounds = 20) => {
  if (n < 2n) return false;

  // Quick check first: most random numbers have a small factor.
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  // Write n - 1 as 2^s * d, with d odd.
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }

  for (let round = 0; round < rounds; round++) {
    const a = randomBetween(2n, n - 2n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue; // this round passes

    let passed = false;
    for (let i = 1; i < s; i++) {
      x = (x * x) % n;
      if (x === n - 1n) {
        passed = true;
        break;
      }
    }
    if (!passed) return false; // a proves that n is composite
  }
  return true;
};

// Random prime with exactly `bits` bits. The top two bits are set to 1 so
// that multiplying two 1024-bit primes always gives a full 2048-bit number.
export const generatePrime = (bits) => {
  if (!Number.isInteger(bits) || bits < 16) {
    throw new RangeError("generatePrime: use a whole number of at least 16 bits");
  }
  const topTwoBits = 3n << BigInt(bits - 2);
  for (;;) {
    const candidate = randomBits(bits) | topTwoBits | 1n; // | 1n makes it odd
    if (isProbablePrime(candidate)) return candidate;
  }
};
