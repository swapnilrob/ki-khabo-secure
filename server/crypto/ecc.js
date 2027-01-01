// Elliptic curve cryptography on secp256k1, written from scratch:
// point arithmetic, key pairs and EC-ElGamal encryption.
//
//   curve      y² = x³ + 7  (mod P)
//   private    d, a random number from 1 to N-1
//   public     Q = d·G
//
// Getting Q from d is quick. Getting d back from Q is the elliptic curve
// discrete logarithm problem, which nobody knows how to solve in practice.
import { mod, modPow, modInverse, bytesToBigInt, bigIntToBytes } from "./bigintMath.js";
import { randomBetween } from "./primes.js";
import { sha256 } from "./sha256.js";

// Curve constants (SEC 2, section 2.4.1)
export const P = 2n ** 256n - 2n ** 32n - 977n; // coordinates are numbers modulo P
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n; // N·G = O
const B = 7n;
export const G = Object.freeze({
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
});

// The point at infinity, O. It is the "zero": A + O = A.
export const INFINITY = null;

const FAILED = "ECC decryption failed"; // one message for every problem

export const isOnCurve = (point) => {
  if (point === INFINITY) return true;
  const { x, y } = point;
  if (x < 0n || x >= P || y < 0n || y >= P) return false;
  return (y * y - x * x * x - B) % P === 0n;
};

// ── Point arithmetic ───────────────────────────────────────────────
// The textbook formulas divide at every step, and dividing modulo P is slow.
// Jacobian coordinates postpone it: (X, Y, Z) stands for the point
// (X / Z², Y / Z³), so a whole multiplication needs one division at the end.

const ZERO = { X: 1n, Y: 1n, Z: 0n }; // infinity
const toJacobian = (p) => (p === INFINITY ? ZERO : { X: p.x, Y: p.y, Z: 1n });

const toPoint = ({ X, Y, Z }) => {
  if (Z === 0n) return INFINITY;
  const zInv = modInverse(Z, P);
  const zInv2 = (zInv * zInv) % P;
  return { x: mod(X * zInv2, P), y: mod(Y * zInv2 * zInv, P) };
};

// 2A. Geometry: the tangent at A meets the curve again; mirror that point.
const jacobianDouble = ({ X, Y, Z }) => {
  if (Z === 0n || Y === 0n) return ZERO;
  const YY = (Y * Y) % P;
  const S = (4n * X * YY) % P;
  const M = (3n * X * X) % P; // the slope (the curve's a is 0)
  const X3 = mod(M * M - 2n * S, P);
  return { X: X3, Y: mod(M * (S - X3) - 8n * YY * YY, P), Z: (2n * Y * Z) % P };
};

// A + B. Geometry: the line through A and B meets the curve again; mirror it.
const jacobianAdd = (a, b) => {
  if (a.Z === 0n) return b;
  if (b.Z === 0n) return a;
  const Z1Z1 = (a.Z * a.Z) % P;
  const Z2Z2 = (b.Z * b.Z) % P;
  const U1 = (a.X * Z2Z2) % P;
  const S1 = (a.Y * b.Z * Z2Z2) % P;
  const H = mod(b.X * Z1Z1 - U1, P);
  const R = mod(b.Y * a.Z * Z1Z1 - S1, P);
  if (H === 0n) return R === 0n ? jacobianDouble(a) : ZERO; // same point, or opposite points
  const HH = (H * H) % P;
  const HHH = (H * HH) % P;
  const V = (U1 * HH) % P;
  const X3 = mod(R * R - HHH - 2n * V, P);
  return { X: X3, Y: mod(R * (V - X3) - S1 * HHH, P), Z: (H * a.Z * b.Z) % P };
};

// k·A by double-and-add, four bits of k at a time:
// double four times, then add 0·A … 15·A from a small table.
const jacobianMultiply = (k, point) => {
  const a = toJacobian(point);
  const table = [ZERO, a];
  for (let i = 2; i < 16; i++) table.push(jacobianAdd(table[i - 1], a));
  let result = ZERO;
  for (const digit of mod(k, N).toString(16)) {
    for (let i = 0; i < 4; i++) result = jacobianDouble(result);
    result = jacobianAdd(result, table[parseInt(digit, 16)]);
  }
  return result;
};

export const add = (a, b) => toPoint(jacobianAdd(toJacobian(a), toJacobian(b)));
export const double = (a) => toPoint(jacobianDouble(toJacobian(a)));
export const negate = (a) => (a === INFINITY ? INFINITY : { x: a.x, y: mod(-a.y, P) });
export const multiply = (k, point) => toPoint(jacobianMultiply(k, point));

// ── Points as bytes ────────────────────────────────────────────────
// 33 bytes: 02 or 03 (y is even or odd), then x. y is worked out again.

const POINT_SIZE = 33;

// The y for which y² = x³ + 7, or null if this x is not on the curve.
// Because P mod 4 = 3, a square root of a is a^((P+1)/4).
const findY = (x) => {
  const square = (x * x * x + B) % P;
  const y = modPow(square, (P + 1n) / 4n, P);
  return (y * y) % P === square ? y : null;
};

export const encodePoint = ({ x, y }) => {
  const out = new Uint8Array(POINT_SIZE);
  out[0] = y & 1n ? 3 : 2;
  out.set(bigIntToBytes(x, 32), 1);
  return out;
};

// Only real points of the curve are accepted. Calculating with other values
// could leak parts of the private key (invalid-curve attack).
export const decodePoint = (bytes) => {
  if (bytes.length !== POINT_SIZE || (bytes[0] !== 2 && bytes[0] !== 3)) throw new Error("Not a point on the curve");
  const x = bytesToBigInt(bytes.slice(1));
  const y = x < P ? findY(x) : null;
  if (y === null) throw new Error("Not a point on the curve");
  const wantOdd = bytes[0] === 3;
  return { x, y: (y & 1n) === (wantOdd ? 1n : 0n) ? y : P - y };
};

// ── Keys ───────────────────────────────────────────────────────────

const makePrivateKey = (d) => {
  if (d < 1n || d >= N) throw new RangeError("ECC private key is out of range");
  return { d, publicKey: multiply(d, G) };
};

export const generateKeyPair = () => makePrivateKey(randomBetween(1n, N - 1n));

// Public key ↔ hex text. Private key ↔ 32 bytes.
export const exportPublicKey = (point) => Buffer.from(encodePoint(point)).toString("hex");
export const importPublicKey = (hex) => decodePoint(new Uint8Array(Buffer.from(hex, "hex")));
export const exportPrivateKey = ({ d }) => bigIntToBytes(d, 32);
export const importPrivateKey = (bytes) => {
  if (bytes.length !== 32) throw new RangeError("ECC private key must be 32 bytes");
  return makePrivateKey(bytesToBigInt(bytes));
};

// ── Text blocks as curve points ────────────────────────────────────
// ElGamal encrypts points, so each block becomes the x of a point:
//
//   [ length | up to 30 bytes of data, padded with zeros | counter ]
//
// About half of all x values are on the curve. The counter goes up until
// this one is (256 misses in a row: a chance of 1 in 2^256).

const BLOCK_DATA = 30;

const blockToPoint = (data) => {
  const bytes = new Uint8Array(32);
  bytes[0] = data.length; // at most 30, so x is always smaller than P
  bytes.set(data, 1);
  for (let counter = 0; counter < 256; counter++) {
    bytes[31] = counter;
    const x = bytesToBigInt(bytes);
    const y = findY(x);
    if (y !== null) return { x, y };
  }
  throw new Error("Could not place the block on the curve");
};

const pointToBlock = (point) => {
  const bytes = point && bigIntToBytes(point.x, 32);
  if (!bytes || bytes[0] > BLOCK_DATA) throw new Error(FAILED);
  return bytes.slice(1, 1 + bytes[0]);
};

// ── EC-ElGamal ─────────────────────────────────────────────────────
//   encrypt   C1 = k·G,  C2 = M + k·Q     with a new random k every time
//   decrypt   M = C2 - d·C1               because d·(k·G) = k·(d·G) = k·Q
//
// Plain ElGamal would also decrypt a changed ciphertext, just to something
// else. So a check value is encrypted along with the message: the first 16
// bytes of SHA-256(label, message). Changed, reordered, missing or moved
// blocks (another record or field has another label) no longer match it.

const utf8 = new TextEncoder();
const CHECK_SIZE = 16;
const CIPHER_BLOCK = 2 * POINT_SIZE; // C1 and C2

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};

// The label is hashed first, so label and message can't run into each other
const checkValue = (message, label) => sha256(concat(sha256(utf8.encode(label)), message)).slice(0, CHECK_SIZE);

export const encrypt = (message, publicKey, label = "") => {
  const data = concat(checkValue(message, label), message);
  const blocks = [];
  for (let i = 0; i < data.length; i += BLOCK_DATA) {
    const M = blockToPoint(data.slice(i, i + BLOCK_DATA));
    const k = randomBetween(1n, N - 1n); // never reused: that would reveal M1 - M2
    const C1 = multiply(k, G);
    const C2 = toPoint(jacobianAdd(toJacobian(M), jacobianMultiply(k, publicKey)));
    if (C2 === INFINITY) { // practically impossible; just draw another k
      i -= BLOCK_DATA;
      continue;
    }
    blocks.push(encodePoint(C1), encodePoint(C2));
  }
  return concat(...blocks);
};

export const decrypt = (ciphertext, privateKey, label = "") => {
  if (ciphertext.length === 0 || ciphertext.length % CIPHER_BLOCK !== 0) throw new Error(FAILED);
  try {
    const blocks = [];
    for (let i = 0; i < ciphertext.length; i += CIPHER_BLOCK) {
      const C1 = decodePoint(ciphertext.slice(i, i + POINT_SIZE));
      const C2 = decodePoint(ciphertext.slice(i + POINT_SIZE, i + CIPHER_BLOCK));
      const shared = jacobianMultiply(N - privateKey.d, C1); // -(d·C1)
      blocks.push(pointToBlock(toPoint(jacobianAdd(toJacobian(C2), shared))));
    }
    const data = concat(...blocks);
    const message = data.slice(CHECK_SIZE);
    const expected = checkValue(message, label);
    let different = data.length < CHECK_SIZE ? 1 : 0;
    for (let i = 0; i < CHECK_SIZE; i++) different |= expected[i] ^ data[i];
    if (different) throw new Error(FAILED);
    return message;
  } catch {
    throw new Error(FAILED);
  }
};
