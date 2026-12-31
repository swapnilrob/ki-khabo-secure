import { Worker } from "node:worker_threads";
import mongoose from "mongoose";
import UserKey from "../models/UserKey.js";
import * as rsa from "../crypto/rsa.js";
import { getAlgorithm } from "./algorithms.js";
import { getMasterKey } from "./secrets.js";
import { LruCache } from "./lru.js";

// Unwrapped private keys, kept only in memory. Unwrapping takes two RSA
// decryptions, which would otherwise happen on every request.
const privateKeys = new LruCache(1000);

const wrapLabel = (keyId) => `UserKey|${keyId}`;

const wrap = (bytes, keyId) =>
  Buffer.from(rsa.encrypt(bytes, getMasterKey().publicKey, wrapLabel(keyId))).toString("base64");

const generatePrivateKey = (algorithm) =>
  new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./keygenWorker.js", import.meta.url), { workerData: { algorithm } });
    worker.once("message", resolve);
    worker.once("error", reject);
    worker.once("exit", (code) => reject(new Error(`Key generation stopped (exit code ${code})`)));
  });

const openKey = (record) => {
  const id = String(record._id);
  let key = privateKeys.get(id);
  if (!key) {
    const algorithm = getAlgorithm(record.algorithm);
    const wrapped = new Uint8Array(Buffer.from(record.wrappedPrivateKey, "base64"));
    key = algorithm.importPrivateKey(rsa.decrypt(wrapped, getMasterKey(), wrapLabel(id)));
    privateKeys.set(id, key);
  }
  // If someone swapped the public key in the database for their own, new data
  // would be encrypted for them. It must match the private key we hold.
  if (getAlgorithm(record.algorithm).publicKeyOf(key) !== record.publicKey) {
    throw new Error(`Public key of ${id} does not match its private key`);
  }
  return key;
};

const newestKey = (user, algorithm) => UserKey.findOne({ user, algorithm }).sort({ version: -1 }).lean();

// Create the next key version for a user. If another request created it first,
// `isTaken` is returned so the caller can decide what to do.
const insertVersion = async (user, algorithm, version, rotatedBy) => {
  const privateBytes = await generatePrivateKey(algorithm);
  const adapter = getAlgorithm(algorithm);
  const _id = new mongoose.Types.ObjectId();
  const record = await UserKey.create({
    _id,
    user,
    algorithm,
    version,
    publicKey: adapter.publicKeyOf(adapter.importPrivateKey(privateBytes)),
    wrappedPrivateKey: wrap(privateBytes, _id),
    rotatedBy,
  });
  return record.toObject();
};

// The key to encrypt new data with. A user's first key is created here.
export const getEncryptionKey = async (user, algorithm) => {
  let record = await newestKey(user, algorithm);
  if (!record) {
    try {
      record = await insertVersion(user, algorithm, 1, null);
    } catch (err) {
      if (err.code !== 11000) throw err; // another request was faster — use its key
      record = await newestKey(user, algorithm);
    }
  }
  openKey(record); // checks that the public key is genuine
  return { id: String(record._id), algorithm, version: record.version, publicKey: record.publicKey };
};

export const addKeyVersion = async (user, algorithm, rotatedBy) => {
  const current = await newestKey(user, algorithm);
  await insertVersion(user, algorithm, (current?.version || 0) + 1, rotatedBy);
  return getEncryptionKey(user, algorithm);
};

// Private keys for many ciphertexts in one query → Map(keyId → key).
// Keys that are missing or damaged are left out and reported in the log.
export const getDecryptionKeys = async (keyIds) => {
  const found = new Map();
  const ids = [...new Set(keyIds)];
  const toLoad = [];
  for (const id of ids) {
    const key = privateKeys.get(id);
    if (key) found.set(id, key);
    else if (mongoose.isValidObjectId(id)) toLoad.push(id);
  }
  if (toLoad.length) {
    for (const record of await UserKey.find({ _id: { $in: toLoad } }).lean()) {
      try {
        found.set(String(record._id), openKey(record));
      } catch (err) {
        console.error(`[KEYS] cannot open key ${record._id}: ${err.message}`);
      }
    }
  }
  return found;
};

export const retireOldKeys = (user, algorithm, activeKeyId) =>
  UserKey.updateMany(
    { user, algorithm, _id: { $ne: activeKeyId }, status: "active" },
    { $set: { status: "retired", retiredAt: new Date() } }
  );

export const deleteUserKeys = async (user) => {
  const records = await UserKey.find({ user }).select("_id").lean();
  await UserKey.deleteMany({ user });
  for (const r of records) privateKeys.delete(String(r._id));
};

// Run once at startup: a wrong MASTER_RSA_KEY should stop the server with a
// clear message, not show up later as unreadable data.
export const checkMasterKey = async () => {
  getMasterKey();
  const record = await UserKey.findOne().sort({ createdAt: -1 }).lean();
  if (!record) return;
  try {
    openKey(record);
  } catch {
    throw new Error("MASTER_RSA_KEY is not the key this database was encrypted with. Put the original key back in server/.env.");
  }
};
