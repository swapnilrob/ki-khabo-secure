import SecurityEvent from "../models/SecurityEvent.js";

// Writing to the log must never break the request that caused the entry
const quietly = (promise) =>
  promise.catch((err) => {
    if (err.code === 11000) return; // another request just made the same entry
    console.error(`[SECURITY LOG] could not save: ${err.message}`);
  });

// A record that failed its tag ("tag_failed") or could not be decrypted
// ("unreadable").
export const logDamaged = (type, model, id, detail = "") => {
  const record = String(id);
  console.error(`[SECURITY] ${type}: ${model} ${record}${detail ? ` (${detail})` : ""}`);
  return quietly(
    SecurityEvent.updateOne(
      { key: `${type}|${model}|${record}` },
      { $set: { type, recordType: model, record, detail, lastSeenAt: new Date() }, $inc: { count: 1 } },
      { upsert: true, setDefaultsOnInsert: false }
    ).exec()
  );
};

export const logEvent = (type, fields = {}) => quietly(SecurityEvent.create({ type, ...fields }));
