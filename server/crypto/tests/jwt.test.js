import test from "node:test";
import assert from "node:assert/strict";
import { signJwt, verifyJwt } from "../jwt.js";
import { hmacSha256 } from "../hmac.js";

const key = new TextEncoder().encode("a test key that is not used anywhere else");
const encode = (object) => Buffer.from(JSON.stringify(object)).toString("base64url");

// Signs anything, to check what verifyJwt refuses even with a good signature
const forge = (header, payload, signingKey = key) => {
  const signed = `${encode(header)}.${encode(payload)}`;
  return `${signed}.${Buffer.from(hmacSha256(signingKey, new TextEncoder().encode(signed))).toString("base64url")}`;
};
const later = Math.floor(Date.now() / 1000) + 60;

test("the signature of the RFC 7515 example (A.1) is reproduced", () => {
  const rfcKey = new Uint8Array(
    Buffer.from("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow", "base64url")
  );
  const signed =
    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" +
    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
  const signature = Buffer.from(hmacSha256(rfcKey, new TextEncoder().encode(signed))).toString("base64url");
  assert.equal(signature, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
  // Genuine, but it expired in 2011
  assert.throws(() => verifyJwt(`${signed}.${signature}`, rfcKey), (err) => err.expired === true);
});

test("a token gives back what was put in", () => {
  const claims = verifyJwt(signJwt({ id: "abc", role: "owner" }, key, 60), key);
  assert.equal(claims.id, "abc");
  assert.equal(claims.role, "owner");
  assert.equal(claims.exp - claims.iat, 60);
});

test("changed, re-signed or unsigned tokens are refused", () => {
  const [header, , signature] = signJwt({ role: "user" }, key, 60).split(".");
  const refused = (token) => assert.throws(() => verifyJwt(token, key), (err) => err.expired === false);

  refused(`${header}.${encode({ role: "admin", exp: later })}.${signature}`);
  refused(forge({ alg: "HS256" }, { role: "admin", exp: later }, new Uint8Array(32)));
  refused(`${encode({ alg: "none" })}.${encode({ role: "admin", exp: later })}.`);
  refused(forge({ alg: "none" }, { role: "admin", exp: later }));
  refused(forge({ alg: "HS256" }, { role: "admin" })); // no expiry
  for (const junk of ["", "a.b", "a.b.c", null, undefined, {}]) refused(junk);
});

test("an expired token is refused and marked as expired", () => {
  assert.throws(() => verifyJwt(signJwt({}, key, -1), key), (err) => err.expired === true);
});
