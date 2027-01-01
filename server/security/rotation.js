import { algorithms } from "./algorithms.js";
import { addKeyVersion, retireOldKeys } from "./keyStore.js";
import { openAll, parseEnvelope, seal } from "./envelope.js";
import { labelFor, secureModels } from "./secureFields.js";
import { TAG, isTagValid, makeTag } from "./integrity.js";
import { logDamaged, logEvent } from "./securityLog.js";
import mongoose from "mongoose";

// Key rotation: give a user a new key version and re-encrypt all their data
// with it. Safe while the user is active: every encrypted value names its own
// key, and a record is only replaced if nobody changed it in the meantime.

const MAX_PASSES = 5;
const rotating = new Set(); // users being rotated right now

// One pass over a user's records → values { moved, left }, records { missed }
const reencrypt = async (userId, key) => {
  let moved = 0;
  let left = 0;
  let missed = 0; // changed by someone else while we were busy
  for (const { model, owner, groups, storedGroups } of secureModels) {
    const names = Object.keys(groups).filter((g) => groups[g].algorithm === key.algorithm);
    if (names.length === 0) continue;

    // The driver's own collection: ciphertext in, ciphertext out
    const { collection } = mongoose.model(model);
    const docs = collection.find({ [owner]: userId, secure: { $exists: true } }, { projection: { secure: 1, [TAG]: 1 } });
    for await (const doc of docs) {
      const old = names.filter((g) => doc.secure[g] && parseEnvelope(doc.secure[g])?.keyId !== key.id);
      if (old.length === 0) continue;

      // Giving a changed record a new tag would make it look genuine
      const stored = storedGroups(doc.secure);
      if (!isTagValid(model, doc._id, stored, doc[TAG])) {
        logDamaged("tag_failed", model, doc._id, "left out of key rotation");
        left += old.length;
        continue;
      }
      const opened = await openAll(old.map((g) => ({ value: doc.secure[g], label: labelFor(model, doc._id, g) })));

      const fresh = {};
      for (const [i, group] of old.entries()) {
        if (!opened[i].ok) {
          left++; // damaged: never overwrite it
          continue;
        }
        fresh[group] = seal(opened[i].plaintext, key, labelFor(model, doc._id, group));
      }
      if (Object.keys(fresh).length === 0) continue;

      // Values and tag change together, and only if the tag is still the same
      const $set = { [TAG]: makeTag(model, doc._id, { ...stored, ...fresh }) };
      for (const [group, value] of Object.entries(fresh)) $set[`secure.${group}`] = value;
      const res = await collection.updateOne({ _id: doc._id, [TAG]: doc[TAG] }, { $set });
      if (res.modifiedCount) moved += Object.keys(fresh).length;
      else missed++;
    }
  }
  return { moved, left, missed };
};

export const rotateUserKeys = async (userId, adminId = null) => {
  const id = String(userId);
  if (rotating.has(id)) throw new Error("This user's keys are already being rotated");
  rotating.add(id);
  try {
    let reencrypted = 0;
    let unreadable = 0;
    for (const algorithm of Object.keys(algorithms)) {
      const key = await addKeyVersion(userId, algorithm, adminId);
      // Usually one pass. Another one catches anything saved with the old key
      // while the first was running.
      let result;
      for (let pass = 0; pass < MAX_PASSES; pass++) {
        result = await reencrypt(userId, key);
        reencrypted += result.moved;
        if (result.moved === 0 && result.missed === 0) break;
      }
      unreadable += result.left;
      await retireOldKeys(userId, algorithm, key.id);
    }
    await logEvent("key_rotated", {
      recordType: "User",
      record: id,
      admin: adminId,
      detail: `${reencrypted} re-encrypted${unreadable ? `, ${unreadable} unreadable` : ""}`,
    });
    return { reencrypted, unreadable };
  } catch (err) {
    await logEvent("rotation_failed", { recordType: "User", record: id, admin: adminId, detail: err.message });
    throw err;
  } finally {
    rotating.delete(id);
  }
};

// ── Rotate everyone, in the background ─────────────────────────────
const idle = { running: false, total: 0, done: 0, failed: 0, reencrypted: 0, unreadable: 0, startedAt: null, finishedAt: null };
let job = { ...idle };

export const rotationJob = () => ({ ...job });

export const startRotateAll = (userIds, adminId) => {
  if (job.running) return false;
  job = { ...idle, running: true, total: userIds.length, startedAt: new Date() };
  (async () => {
    for (const id of userIds) {
      try {
        const { reencrypted, unreadable } = await rotateUserKeys(id, adminId);
        job.reencrypted += reencrypted;
        job.unreadable += unreadable;
        job.done++;
      } catch (err) {
        console.error(`[KEYS] rotation failed for user ${id}: ${err.message}`);
        job.failed++;
      }
    }
    job.running = false;
    job.finishedAt = new Date();
  })();
  return true;
};
