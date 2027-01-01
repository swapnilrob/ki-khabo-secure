import { getAlgorithm } from "./algorithms.js";
import { getDecryptionKeys } from "./keyStore.js";
import { LruCache } from "./lru.js";
import { logDamaged } from "./securityLog.js";

// How an encrypted value looks in the database:
//
//   <rsa or ecc>.<key id>.<ciphertext in base64>
//
// It names the key it was encrypted with, so old and new key versions can
// exist side by side while a rotation is running.

const utf8 = new TextEncoder();
const text = new TextDecoder("utf-8", { fatal: true });

// Recently decrypted values, in memory only. One decryption takes several
// milliseconds and the same names are shown again and again.
const decrypted = new LruCache(5000);

export const parseEnvelope = (value) => {
  const [algorithm, keyId, data, extra] = String(value).split(".");
  return data && extra === undefined ? { algorithm, keyId, data } : null;
};

export const seal = (plaintext, key, label) => {
  const bytes = getAlgorithm(key.algorithm).encrypt(utf8.encode(plaintext), key.publicKey, label);
  return `${key.algorithm}.${key.id}.${Buffer.from(bytes).toString("base64")}`;
};

// Let other requests run in between a long series of decryptions
const breathe = () => new Promise((resolve) => setImmediate(resolve));

// Decrypt many values. items: [{ value, label }] → same order, each
// { ok: true, plaintext } or { ok: false }.
export const openAll = async (items) => {
  const cacheKey = (item) => `${item.label}\n${item.value}`;
  const results = items.map((item) => {
    const hit = decrypted.get(cacheKey(item));
    return hit === undefined ? null : { ok: true, plaintext: hit };
  });

  const todo = items.map((item, i) => ({ item, i, parsed: parseEnvelope(item.value) })).filter(({ i }) => !results[i]);
  if (todo.length === 0) return results;

  const keys = await getDecryptionKeys(todo.map(({ parsed }) => parsed?.keyId).filter(Boolean));
  let done = 0;
  for (const { item, i, parsed } of todo) {
    if (done++ % 5 === 4) await breathe();
    try {
      const key = keys.get(parsed.keyId);
      const bytes = getAlgorithm(parsed.algorithm).decrypt(new Uint8Array(Buffer.from(parsed.data, "base64")), key, item.label);
      const plaintext = text.decode(bytes);
      decrypted.set(cacheKey(item), plaintext);
      results[i] = { ok: true, plaintext };
    } catch {
      const [model, id, group] = item.label.split("|");
      logDamaged("unreadable", model, id, group);
      results[i] = { ok: false };
    }
  }
  return results;
};
