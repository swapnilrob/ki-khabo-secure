import test from "node:test";
import assert from "node:assert/strict";
import { modPow, bitLength } from "../bigintMath.js";
import {
  generateKeyPair, encrypt, decrypt,
  exportPublicKey, importPublicKey, exportPrivateKey, importPrivateKey,
} from "../rsa.js";

const text = new TextEncoder();
const read = (bytes) => new TextDecoder().decode(bytes);
const key = generateKeyPair();
const other = generateKeyPair();

test("key pair: 2048-bit n, and d undoes e", () => {
  const { n, e } = key.publicKey;
  assert.equal(bitLength(n), 2048);
  assert.equal(modPow(modPow(123456789n, e, n), key.d, n), 123456789n);
});

test("encrypts and decrypts, including Bangla, empty and long text", () => {
  for (const message of ["a", "", "কি খাবো? ৳300", "x".repeat(190), "x".repeat(191), "আম".repeat(400)]) {
    const c = encrypt(text.encode(message), key.publicKey, "User:1:name");
    assert.equal(c.length % 256, 0);
    assert.equal(read(decrypt(c, key, "User:1:name")), message);
  }
});

test("the same message never encrypts to the same ciphertext", () => {
  const m = text.encode("Dhaka");
  assert.notDeepEqual(encrypt(m, key.publicKey), encrypt(m, key.publicKey));
});

test("rejects the wrong key, wrong label and changed data", () => {
  const c = encrypt(text.encode("secret"), key.publicKey, "User:1:name");
  assert.throws(() => decrypt(c, other, "User:1:name"), /decryption failed/);
  assert.throws(() => decrypt(c, key, "User:2:name"), /decryption failed/);
  const changed = c.slice();
  changed[100] ^= 1;
  assert.throws(() => decrypt(changed, key, "User:1:name"), /decryption failed/);
  assert.throws(() => decrypt(c.slice(1), key, "User:1:name"), /decryption failed/);
  assert.throws(() => decrypt(new Uint8Array(256).fill(255), key), /decryption failed/);
});

test("rejects reordered or missing blocks of a long message", () => {
  const c = encrypt(text.encode("x".repeat(300)), key.publicKey, "L");
  const swapped = new Uint8Array([...c.slice(256), ...c.slice(0, 256)]);
  assert.throws(() => decrypt(swapped, key, "L"), /decryption failed/);
  assert.throws(() => decrypt(c.slice(0, 256), key, "L"), /decryption failed/);
});

test("keys survive export and import", () => {
  const pub = importPublicKey(exportPublicKey(key.publicKey));
  const priv = importPrivateKey(exportPrivateKey(key));
  assert.equal(exportPrivateKey(key).length, 256);
  assert.equal(read(decrypt(encrypt(text.encode("hi"), pub), priv)), "hi");
});
