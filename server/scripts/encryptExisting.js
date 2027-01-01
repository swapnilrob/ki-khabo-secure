// Encrypts data that was saved before encryption was added, removes the
// plaintext, and gives every record its integrity tag. Safe to run again:
// finished records are skipped.
//
// A record without a tag is trusted as it is now, so run this only when the
// server asks for it, not to "repair" a record that lost its tag.
//
//   cd server && npm run encrypt:data
//
// Refuses to touch a database whose name doesn't contain "secure", so it
// can't be run against the CSE471 database by mistake.
import dotenv from "dotenv";
import mongoose from "mongoose";
import connectDB from "../config/db.js";
import "../models/User.js";
import "../models/Restaurant.js";
import "../models/Notification.js";
import "../models/Order.js";
import "../models/Post.js";
import "../models/Comment.js";
import "../models/Review.js";
import "../models/ChatMessage.js";
import "../models/OrderMessage.js";
import { secureModels } from "../security/secureFields.js";
import { checkMasterKey } from "../security/keyStore.js";
import { getTagKey } from "../security/secrets.js";
import { TAG, isTagValid, makeTag } from "../security/integrity.js";
import { logDamaged, logEvent } from "../security/securityLog.js";

dotenv.config();

const OLD_INDEXES = { User: "email_1", Restaurant: "tradeLicenseNo_1" };

const run = async () => {
  await connectDB();
  const { name } = mongoose.connection;
  if (!name.includes("secure")) {
    throw new Error(`This is the database "${name}". Expected a name containing "secure" — check MONGO_URI.`);
  }
  getTagKey();
  await checkMasterKey();
  console.log(`Encrypting existing data in "${name}"…`);

  // The restaurant's reply used to be ownerResponse.text
  await mongoose.model("Review").collection.updateMany(
    { "ownerResponse.text": { $exists: true } },
    { $rename: { "ownerResponse.text": "ownerReply" } }
  );

  let tagged = 0;
  for (const { model, owner, groups, fields, Plain, sealGroups, indexValues, storedGroups } of secureModels) {
    const Model = mongoose.model(model);
    const { collection } = Model;

    // The old unique indexes would treat every record without a plaintext
    // email as a duplicate
    const indexes = await collection.indexes().catch(() => []);
    if (indexes.some((i) => i.name === OLD_INDEXES[model])) await collection.dropIndex(OLD_INDEXES[model]);
    await Model.createIndexes();

    let done = 0;
    let skipped = 0;
    const stale = await collection
      .find({ $or: [{ [TAG]: { $exists: false } }, ...fields.map((f) => ({ [f]: { $exists: true } }))] })
      .toArray();
    for (const doc of stale) {
      if (!doc[owner]) {
        console.warn(`⚠️  ${model} ${doc._id} has no owner — skipped`);
        skipped++;
        continue;
      }
      const stored = storedGroups(doc.secure);
      if (doc[TAG] && !isTagValid(model, doc._id, stored, doc[TAG])) {
        await logDamaged("tag_failed", model, doc._id, "left out of the migration");
        skipped++;
        continue;
      }
      // Never replace a value that is already encrypted
      const todo = Object.keys(groups).filter((g) => !doc.secure?.[g] && groups[g].fields.some((f) => doc[f] !== undefined));
      const plaintext = fields.some((f) => doc[f] !== undefined);
      const plain = new Plain(Object.fromEntries(fields.filter((f) => doc[f] !== undefined).map((f) => [f, doc[f]])));
      const sealed = await sealGroups(doc[owner], doc._id, plain, todo);

      const $set = { ...indexValues(plain, todo), [TAG]: makeTag(model, doc._id, { ...stored, ...sealed }) };
      for (const [group, value] of Object.entries(sealed)) if (value) $set[`secure.${group}`] = value;
      const $unset = Object.fromEntries(fields.map((f) => [f, 1]));
      await collection.updateOne({ _id: doc._id }, { $set, $unset });
      if (plaintext) done++;
      if (!doc[TAG]) tagged++;
    }
    console.log(`✅ ${model}: ${done} encrypted${skipped ? `, ${skipped} skipped` : ""}`);
  }
  if (tagged) await logEvent("records_tagged", { detail: `${tagged} records got their first tag (npm run encrypt:data)` });
  console.log(`✅ ${tagged} records got an integrity tag`);
  await mongoose.disconnect();
};

run().catch(async (err) => {
  console.error("❌", err.message);
  await mongoose.disconnect();
  process.exit(1);
});
