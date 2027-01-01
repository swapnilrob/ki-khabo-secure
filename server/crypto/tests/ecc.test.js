import test from "node:test";
import assert from "node:assert/strict";
import {
  G, N, P, INFINITY, isOnCurve, add, double, negate, multiply, encodePoint, decodePoint,
  generateKeyPair, exportPublicKey, importPublicKey, exportPrivateKey, importPrivateKey, encrypt, decrypt,
} from "../ecc.js";

const text = new TextEncoder();
const read = (bytes) => new TextDecoder().decode(bytes);
const hex = (n) => n.toString(16).padStart(64, "0");
const key = generateKeyPair();

// Published multiples of the secp256k1 base point: k, x, y
const VECTORS = [
  [2n, "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", "1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a"],
  [3n, "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", "388f7b0f632de8140fe337e62a37f3566500a99934c2231b6cb9fd7584b8e672"],
  [20n, "4ce119c96e2fa357200b559b2f7dd5a5f02d5290aff74b03f3e471b273211c97", "12ba26dcb10ec1625da61fa10a844c676162948271d96967450288ee9233dc3a"],
  [112233445566778899n, "a90cc3d3f3e146daadfc74ca1372207cb4b725ae708cef713a98edd73d99ef29", "5a79d6b289610c68bc3b47f3d72f9788a26a06868b4d8e433e1e2ad76fb7dc76"],
  [N - 1n, "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", "b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777"],
];

test("multiplication matches the published points", () => {
  for (const [k, x, y] of VECTORS) {
    const point = multiply(k, G);
    assert.equal(hex(point.x), x);
    assert.equal(hex(point.y), y);
  }
});

test("adding, doubling and the point at infinity", () => {
  assert.deepEqual(add(G, G), double(G));
  assert.deepEqual(add(double(G), G), multiply(3n, G));
  assert.deepEqual(add(G, INFINITY), { ...G });
  assert.deepEqual(add(INFINITY, G), { ...G });
  assert.equal(add(G, negate(G)), INFINITY);
  assert.equal(multiply(N, G), INFINITY);
  assert.equal(multiply(0n, G), INFINITY);
  assert.equal(double(INFINITY), INFINITY);
  const [a, b] = [multiply(123n, G), multiply(456n, G)];
  assert.deepEqual(add(a, b), multiply(579n, G));
  assert.ok(isOnCurve(add(a, b)));
});

test("points survive being written as 33 bytes; other values are refused", () => {
  for (const k of [1n, 2n, 3n, 77n]) {
    const point = multiply(k, G);
    assert.deepEqual(decodePoint(encodePoint(point)), point);
  }
  const notOnCurve = new Uint8Array(33);
  notOnCurve[0] = 2;
  notOnCurve[32] = 5; // x = 5 has no point
  assert.throws(() => decodePoint(notOnCurve));
  assert.throws(() => decodePoint(new Uint8Array(33)));
  assert.throws(() => decodePoint(new Uint8Array(32)));
  const tooBig = new Uint8Array(33).fill(0xff);
  tooBig[0] = 2; // x is larger than P
  assert.throws(() => decodePoint(tooBig));
  assert.equal(isOnCurve({ x: 1n, y: 1n }), false);
  assert.equal(isOnCurve({ x: G.x + P, y: G.y }), false);
});

test("keys survive export and import; invalid ones are refused", () => {
  const copy = importPrivateKey(exportPrivateKey(key));
  assert.deepEqual(copy, key);
  assert.deepEqual(importPublicKey(exportPublicKey(key.publicKey)), key.publicKey);
  assert.equal(exportPublicKey(key.publicKey).length, 66);
  assert.throws(() => importPrivateKey(new Uint8Array(32)));
  assert.throws(() => importPrivateKey(new Uint8Array(32).fill(255)));
  assert.throws(() => importPrivateKey(new Uint8Array(31).fill(1)));
});

test("encrypts and decrypts, including Bangla, emoji, empty and long text", () => {
  for (const message of ["", "a", "x".repeat(13), "x".repeat(14), "x".repeat(15), "x".repeat(44), "কি খাবো? ৳300 🍛", "আম".repeat(200), "\0\0a\0"]) {
    const c = encrypt(text.encode(message), key.publicKey, "Post|1|text");
    assert.equal(c.length % 66, 0);
    assert.equal(read(decrypt(c, key, "Post|1|text")), message);
  }
});

test("the same text gives a different ciphertext each time, in every block", () => {
  const message = text.encode("same text ".repeat(9));
  const a = encrypt(message, key.publicKey);
  const b = encrypt(message, key.publicKey);
  const firstPoints = new Set();
  for (const c of [a, b]) {
    for (let i = 0; i < c.length; i += 66) firstPoints.add(Buffer.from(c.slice(i, i + 33)).toString("hex"));
  }
  assert.equal(firstPoints.size, (a.length + b.length) / 66);
});

test("rejects changed, moved, reordered, missing and foreign data", () => {
  const message = text.encode("m".repeat(100));
  const c = encrypt(message, key.publicKey, "Post|1|text");
  const fails = (bytes, k = key, label = "Post|1|text") =>
    assert.throws(() => decrypt(bytes, k, label), { message: "ECC decryption failed" });

  for (const i of [0, 1, 20, 33, 40, 65, 66, 100, c.length - 1]) {
    const changed = c.slice();
    changed[i] ^= 1;
    fails(changed);
  }
  fails(c, key, "Post|2|text");
  fails(c, key, "Comment|1|text");
  fails(c, generateKeyPair());
  fails(c.slice(66));
  fails(c.slice(0, -66));
  fails(c.slice(0, -1));
  fails(new Uint8Array(0));
  const swapped = c.slice();
  swapped.set(c.slice(66, 132), 0);
  swapped.set(c.slice(0, 66), 66);
  fails(swapped);
  // ElGamal's weakness: adding a point to C2 shifts the message. The check catches it.
  const shifted = c.slice();
  shifted.set(encodePoint(add(decodePoint(c.slice(33, 66)), G)), 33);
  fails(shifted);
});
