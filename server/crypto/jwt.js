// JSON Web Tokens (RFC 7519) signed with our own HMAC-SHA256 ("HS256").
//
//   base64url(header) . base64url(payload) . base64url(HMAC(key, the first two))
//
// The payload can be read by anyone. The signature is what nobody can make
// without the key.
import { hmacSha256, equalBytes } from "./hmac.js";

const utf8 = new TextEncoder();
const HEADER = { alg: "HS256", typ: "JWT" };

const toText = (data) => Buffer.from(data).toString("base64url");
const fromText = (text) => new Uint8Array(Buffer.from(text, "base64url"));
const parse = (text) => JSON.parse(Buffer.from(text, "base64url").toString("utf8"));
const nowInSeconds = () => Math.floor(Date.now() / 1000);

export class TokenError extends Error {
  constructor(message, expired = false) {
    super(message);
    this.expired = expired;
  }
}

export const signJwt = (payload, key, lifetimeInSeconds) => {
  const iat = nowInSeconds();
  const claims = { ...payload, iat, exp: iat + lifetimeInSeconds };
  const signed = `${toText(JSON.stringify(HEADER))}.${toText(JSON.stringify(claims))}`;
  return `${signed}.${toText(hmacSha256(key, utf8.encode(signed)))}`;
};

// → the payload. Throws a TokenError; its `expired` is true if the token is
// genuine and only too old.
export const verifyJwt = (token, key) => {
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 3) throw new TokenError("Not a token");
  const [header, payload, signature] = parts;

  // Signature first: nothing inside is trusted, or even read, before that
  const expected = hmacSha256(key, utf8.encode(`${header}.${payload}`));
  if (!equalBytes(fromText(signature), expected)) throw new TokenError("Wrong signature");

  let claims;
  try {
    // Never let the token choose the algorithm ("alg": "none" is a classic attack)
    if (parse(header).alg !== HEADER.alg) throw new Error();
    claims = parse(payload);
  } catch {
    throw new TokenError("Not a token");
  }
  if (!Number.isInteger(claims?.exp)) throw new TokenError("Token has no expiry");
  if (claims.exp <= nowInSeconds()) throw new TokenError("Token expired", true);
  return claims;
};
