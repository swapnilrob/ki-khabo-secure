// RSA-2048 with OAEP padding (RFC 8017), written from scratch.
import { modPow, modInverse, gcd, bitLength, bytesToBigInt, bigIntToBytes } from "./bigintMath.js";
import { generatePrime } from "./primes.js";
import { randomBytes } from "./random.js";
import { sha256 } from "./sha256.js";

export const RSA_BITS = 2048;
const E = 65537n; // the usual public exponent
const HASH_LENGTH = 32;

const utf8 = new TextEncoder();

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
};

const xor = (a, b) => a.map((byte, i) => byte ^ b[i]);

// ── Keys ───────────────────────────────────────────────────────────

const makePublicKey = (n, e = E) => ({ n, e, size: Math.ceil(bitLength(n) / 8) });

// Everything else in a private key can be worked out from the two primes.
const makePrivateKey = (p, q) => {
  const phi = (p - 1n) * (q - 1n);
  const d = modInverse(E, phi);
  return {
    p,
    q,
    d,
    dp: d % (p - 1n), // these three make decryption about 4× faster
    dq: d % (q - 1n),
    qInv: modInverse(q, p),
    publicKey: makePublicKey(p * q),
  };
};

export const generateKeyPair = (bits = RSA_BITS) => {
  if (bits % 16 !== 0 || bits < 1024) throw new RangeError("generateKeyPair: use 1024 bits or more");
  for (;;) {
    const p = generatePrime(bits / 2);
    const q = generatePrime(bits / 2);
    if (p === q) continue;
    if (gcd(E, (p - 1n) * (q - 1n)) !== 1n) continue; // e must have an inverse
    return makePrivateKey(p, q);
  }
};

// Public key ↔ hex text. Private key ↔ bytes (p then q, equal lengths).
export const exportPublicKey = ({ n }) => n.toString(16);
export const importPublicKey = (hex) => makePublicKey(BigInt(`0x${hex}`));

export const exportPrivateKey = ({ p, q, publicKey }) => {
  const half = publicKey.size / 2;
  return concat(bigIntToBytes(p, half), bigIntToBytes(q, half));
};
export const importPrivateKey = (bytes) => {
  const half = bytes.length / 2;
  return makePrivateKey(bytesToBigInt(bytes.slice(0, half)), bytesToBigInt(bytes.slice(half)));
};

// ── The RSA operation itself ───────────────────────────────────────

// c = m^e mod n
const rsaPublic = (m, { n, e }) => modPow(m, e, n);

// m = c^d mod n, done modulo p and q separately and then combined
// (Chinese Remainder Theorem).
const rsaPrivate = (c, { p, q, dp, dq, qInv }) => {
  const m1 = modPow(c, dp, p);
  const m2 = modPow(c, dq, q);
  const h = (qInv * (((m1 - m2) % p) + p)) % p;
  return m2 + h * q;
};

// ── OAEP padding ───────────────────────────────────────────────────

// Stretch a seed into `length` pseudo-random bytes (MGF1).
const mgf1 = (seed, length) => {
  const blocks = [];
  for (let i = 0; i * HASH_LENGTH < length; i++) {
    blocks.push(sha256(concat(seed, bigIntToBytes(BigInt(i), 4))));
  }
  return concat(...blocks).slice(0, length);
};

const oaepEncode = (message, size, label) => {
  const padding = new Uint8Array(size - message.length - 2 * HASH_LENGTH - 2);
  const block = concat(sha256(label), padding, new Uint8Array([1]), message);
  const seed = randomBytes(HASH_LENGTH);
  const maskedBlock = xor(block, mgf1(seed, block.length));
  const maskedSeed = xor(seed, mgf1(maskedBlock, HASH_LENGTH));
  return concat(new Uint8Array([0]), maskedSeed, maskedBlock);
};

const oaepDecode = (encoded, label) => {
  const maskedSeed = encoded.slice(1, 1 + HASH_LENGTH);
  const maskedBlock = encoded.slice(1 + HASH_LENGTH);
  const seed = xor(maskedSeed, mgf1(maskedBlock, HASH_LENGTH));
  const block = xor(maskedBlock, mgf1(seed, maskedBlock.length));

  // Check everything before failing, and give one error for every problem:
  // telling an attacker which check failed would help them decrypt.
  const labelHash = sha256(label);
  let bad = encoded[0];
  for (let i = 0; i < HASH_LENGTH; i++) bad |= block[i] ^ labelHash[i];
  let start = -1;
  for (let i = HASH_LENGTH; i < block.length; i++) {
    if (start !== -1) continue;
    if (block[i] === 1) start = i + 1;
    else if (block[i] !== 0) bad |= 1;
  }
  if (bad !== 0 || start === -1) throw new Error("RSA decryption failed");
  return block.slice(start);
};

// ── Encrypt and decrypt messages of any length ─────────────────────

// Longest message one RSA block can hold: 190 bytes for a 2048-bit key.
const maxChunk = (size) => size - 2 * HASH_LENGTH - 2;

// The label is not secret and not stored. It ties each block to its place
// (which record, which field, block 2 of 3 …), so blocks can't be moved,
// reordered or dropped without decryption failing.
const chunkLabel = (label, index, total) => utf8.encode(`${label}|${index + 1}/${total}`);

export const encrypt = (message, publicKey, label = "") => {
  const { size } = publicKey;
  const step = maxChunk(size);
  const total = Math.max(1, Math.ceil(message.length / step));
  const blocks = [];
  for (let i = 0; i < total; i++) {
    const chunk = message.slice(i * step, (i + 1) * step);
    const encoded = oaepEncode(chunk, size, chunkLabel(label, i, total));
    blocks.push(bigIntToBytes(rsaPublic(bytesToBigInt(encoded), publicKey), size));
  }
  return concat(...blocks);
};

export const decrypt = (ciphertext, privateKey, label = "") => {
  const { size, n } = privateKey.publicKey;
  if (ciphertext.length === 0 || ciphertext.length % size !== 0) {
    throw new Error("RSA decryption failed");
  }
  const total = ciphertext.length / size;
  const chunks = [];
  for (let i = 0; i < total; i++) {
    const c = bytesToBigInt(ciphertext.slice(i * size, (i + 1) * size));
    if (c >= n) throw new Error("RSA decryption failed");
    const encoded = bigIntToBytes(rsaPrivate(c, privateKey), size);
    chunks.push(oaepDecode(encoded, chunkLabel(label, i, total)));
  }
  return concat(...chunks);
};
