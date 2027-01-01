import { Worker } from "node:worker_threads";
import { equalBytes } from "../crypto/hmac.js";
import { randomBytes } from "../crypto/random.js";

// How a password is stored:
//
//   pbkdf2-sha256$<iterations>$<salt in base64>$<hash in base64>
//
// The salt is different for every password, so equal passwords look different
// and a table of ready-made hashes is useless. The iteration count is stored
// too: it can be raised later without breaking passwords saved earlier.

const SCHEME = "pbkdf2-sha256";
const ITERATIONS = 600_000; // OWASP's recommendation for PBKDF2-HMAC-SHA256
const SALT_LENGTH = 16;
const MAX_WORKERS = 2; // hashes at the same time; the rest wait their turn

// Matches stored passwords in our own format (also used in database queries)
export const HASH_FORMAT = /^pbkdf2-sha256\$/;

let running = 0;
const waiting = [];

const runWorker = (workerData) =>
  new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./passwordWorker.js", import.meta.url), { workerData });
    worker.once("message", resolve);
    worker.once("error", reject);
    worker.once("exit", (code) => reject(new Error(`Password hashing stopped (exit code ${code})`)));
  });

const slowHash = async (password, salt, iterations) => {
  if (running >= MAX_WORKERS) await new Promise((resolve) => waiting.push(resolve));
  else running++;
  try {
    return await runWorker({ password, salt, iterations });
  } finally {
    const next = waiting.shift();
    if (next) next(); // hands its place to the next one in line
    else running--;
  }
};

const toText = (bytes) => Buffer.from(bytes).toString("base64");
const fromText = (text) => new Uint8Array(Buffer.from(text, "base64"));

export const hashPassword = async (password) => {
  const salt = randomBytes(SALT_LENGTH);
  const hash = await slowHash(password, salt, ITERATIONS);
  return [SCHEME, ITERATIONS, toText(salt), toText(hash)].join("$");
};

// `stored` may be missing (no such account) or in the old bcrypt format. The
// answer is then always no, but it takes just as long, so the time doesn't
// show whether an account exists.
export const verifyPassword = async (password, stored) => {
  const [scheme, iterations, salt, hash] = String(stored || "").split("$");
  if (scheme !== SCHEME || !hash) {
    await slowHash(password, new Uint8Array(SALT_LENGTH), ITERATIONS);
    return false;
  }
  return equalBytes(await slowHash(password, fromText(salt), Number(iterations)), fromText(hash));
};
