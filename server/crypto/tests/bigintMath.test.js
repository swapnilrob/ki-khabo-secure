import test from "node:test";
import assert from "node:assert/strict";
import {
  mod, modPow, gcd, modInverse, bitLength, bytesToBigInt, bigIntToBytes,
} from "../bigintMath.js";

test("mod is never negative", () => {
  assert.equal(mod(-7n, 5n), 3n);
  assert.equal(mod(7n, 5n), 2n);
});

test("modPow matches known values", () => {
  assert.equal(modPow(4n, 13n, 497n), 445n);
  assert.equal(modPow(5n, 0n, 7n), 1n);
  assert.equal(modPow(5n, 3n, 1n), 0n);
});

test("modPow: Fermat's little theorem on a 521-bit prime", () => {
  const p = 2n ** 521n - 1n;
  assert.equal(modPow(123456789n, p - 1n, p), 1n);
});

test("gcd", () => {
  assert.equal(gcd(48n, 18n), 6n);
  assert.equal(gcd(17n, 3120n), 1n);
});

test("modInverse", () => {
  assert.equal(modInverse(17n, 3120n), 2753n);
  assert.equal(modInverse(-3n, 11n), 7n);
  assert.throws(() => modInverse(6n, 9n), /no inverse/);
});

test("textbook RSA works with these functions", () => {
  const n = 61n * 53n;
  const e = 17n;
  const d = modInverse(e, 60n * 52n);
  const cipher = modPow(65n, e, n);
  assert.equal(cipher, 2790n);
  assert.equal(modPow(cipher, d, n), 65n);
});

test("bytes and numbers convert both ways", () => {
  assert.equal(bytesToBigInt(new Uint8Array([1, 0])), 256n);
  assert.deepEqual(bigIntToBytes(256n, 4), new Uint8Array([0, 0, 1, 0]));
  assert.throws(() => bigIntToBytes(256n, 1), /does not fit/);
  assert.equal(bitLength(255n), 8);
});
