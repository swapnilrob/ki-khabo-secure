import test from "node:test";
import assert from "node:assert/strict";
import { sha256 } from "../sha256.js";
import { equalBytes, hmacSha256 } from "../hmac.js";
import { HmacDrbg, randomBytes } from "../random.js";
import { pbkdf2 } from "../pbkdf2.js";

// Every expected value below is published, not produced by our own code.
const bytes = (text) => new TextEncoder().encode(text);
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
const hex = (data) => Buffer.from(data).toString("hex");

test("SHA-256: FIPS 180-4 examples", () => {
  assert.equal(hex(sha256(bytes(""))), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hex(sha256(bytes("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(
    hex(sha256(bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
  );
  assert.equal(hex(sha256(bytes("a".repeat(1_000_000)))), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
});

test("SHA-256: one changed letter changes about half of the 256 bits", () => {
  const a = sha256(bytes("Ki Khabo"));
  const b = sha256(bytes("Ki Khabp"));
  const changed = a.reduce((sum, byte, i) => sum + (byte ^ b[i]).toString(2).replaceAll("0", "").length, 0);
  assert.ok(changed > 90 && changed < 166, `${changed} bits changed`);
});

test("HMAC-SHA256: RFC 4231 examples", () => {
  assert.equal(
    hex(hmacSha256(new Uint8Array(20).fill(0x0b), bytes("Hi There"))),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
  );
  assert.equal(
    hex(hmacSha256(bytes("Jefe"), bytes("what do ya want for nothing?"))),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
  );
  // A key longer than one block is hashed first
  assert.equal(
    hex(hmacSha256(new Uint8Array(131).fill(0xaa), bytes("Test Using Larger Than Block-Size Key - Hash Key First"))),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
  );
});

test("equalBytes", () => {
  assert.ok(equalBytes(fromHex("0102ff"), fromHex("0102ff")));
  assert.ok(!equalBytes(fromHex("0102ff"), fromHex("0102fe")));
  assert.ok(!equalBytes(fromHex("0102ff"), fromHex("0102")));
});

test("PBKDF2-HMAC-SHA256: RFC 7914 examples", () => {
  assert.equal(
    hex(pbkdf2(bytes("passwd"), bytes("salt"), 1, 64)),
    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
  );
  assert.equal(
    hex(pbkdf2(bytes("Password"), bytes("NaCl"), 80000, 64)),
    "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
  );
});

test("random generator: NIST HMAC_DRBG example (SHA-256)", () => {
  const seed = "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488" + "659ba96c601dc69fc902940805ec0ca8";
  const generator = new HmacDrbg(fromHex(seed));
  generator.generate(128); // NIST publishes the second output
  assert.equal(
    hex(generator.generate(128)),
    "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89" +
      "d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1" +
      "07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668" +
      "961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8"
  );
});

test("randomBytes: right length, never the same twice, no favourite byte", () => {
  for (const n of [0, 1, 31, 32, 33, 70000]) assert.equal(randomBytes(n).length, n);
  const seen = new Set(Array.from({ length: 3000 }, () => hex(randomBytes(16)))); // also passes a reseed
  assert.equal(seen.size, 3000);

  const counts = new Array(256).fill(0);
  for (const b of randomBytes(256 * 400)) counts[b]++;
  assert.ok(Math.min(...counts) > 250 && Math.max(...counts) < 550);
});
