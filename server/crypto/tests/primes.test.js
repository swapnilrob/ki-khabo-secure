import test from "node:test";
import assert from "node:assert/strict";
import { bitLength } from "../bigintMath.js";
import { randomBetween, isProbablePrime, generatePrime } from "../primes.js";

test("agrees with simple division for every number up to 5000", () => {
  for (let n = 0; n <= 5000; n++) {
    let prime = n > 1;
    for (let i = 2; i * i <= n; i++) if (n % i === 0) prime = false;
    assert.equal(isProbablePrime(BigInt(n)), prime, `wrong for ${n}`);
  }
});

test("accepts large known primes", () => {
  assert.ok(isProbablePrime(2n ** 127n - 1n));
  assert.ok(isProbablePrime(2n ** 521n - 1n));
  assert.ok(isProbablePrime(2n ** 256n - 2n ** 32n - 977n)); // secp256k1's prime
});

test("rejects large composites with no small factors", () => {
  assert.equal(isProbablePrime((2n ** 127n - 1n) * (2n ** 89n - 1n)), false);
  assert.equal(isProbablePrime((2n ** 61n - 1n) ** 2n), false);
});

test("randomBetween stays in range and reaches both ends", () => {
  const seen = new Set();
  for (let i = 0; i < 1000; i++) seen.add(randomBetween(5n, 9n));
  assert.deepEqual([...seen].sort(), [5n, 6n, 7n, 8n, 9n]);
});

test("generatePrime gives odd numbers of the exact size", () => {
  for (const bits of [16, 64, 256]) {
    const p = generatePrime(bits);
    assert.equal(bitLength(p), bits);
    assert.equal(p & 1n, 1n);
  }
});

test("two 1024-bit primes make a 2048-bit modulus", () => {
  const p = generatePrime(1024);
  const q = generatePrime(1024);
  assert.notEqual(p, q);
  assert.equal(bitLength(p * q), 2048);
});
