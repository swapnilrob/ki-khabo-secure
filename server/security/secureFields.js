import mongoose from "mongoose";
import { openAll, seal } from "./envelope.js";
import { getEncryptionKey } from "./keyStore.js";
import { blindIndex } from "./blindIndex.js";
import { IntegrityError, TAG, isTagValid, makeTag } from "./integrity.js";
import { logDamaged } from "./securityLog.js";

// Mongoose plugin: keeps chosen fields encrypted in the database while the
// rest of the code goes on using them normally (user.name, user.email = …).
//
//   schema.plugin(secureFields, {
//     model: "User",
//     owner: "_id",                      // whose key encrypts it
//     fields: { name: { type: String, required: true }, … },
//     groups: { name: { algorithm: "rsa", fields: ["name"] }, … },
//     blindIndexes: { email: "emailIndex" },   // searchable by exact value
//   });
//
// In MongoDB only `secure.<group>` (ciphertext), the blind indexes and
// `secureTag` exist. The tag (integrity.js) is checked on every read: if it is
// wrong, nothing in that record is decrypted.
// The plaintext fields are virtuals, so Mongoose has no way to save them.
//
// Reading: find/findOne/findOneAndUpdate, populate and .lean() all decrypt.
// Writing: only create() and save(). Update queries on these fields throw.
// NOT covered: aggregate() — leave `secure` and `secureTag` out of what it returns.

export const UNREADABLE = "[unreadable]";
export const secureModels = []; // used by key rotation and the migration

export const labelFor = (model, id, group) => `${model}|${id}|${group}`;

const READS = ["find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace"];
const QUERIES = [...READS, "countDocuments", "distinct", "updateOne", "updateMany", "deleteOne", "deleteMany", "replaceOne"];

export default function secureFields(schema, { model, owner, fields, groups, blindIndexes = {} }) {
  // Validates, trims and casts the plaintext exactly like a normal schema
  const Plain = mongoose.model(
    `${model}Plaintext`,
    new mongoose.Schema(fields, { _id: false, id: false, autoCreate: false, autoIndex: false })
  );
  const groupOf = {};
  for (const [group, { fields: names }] of Object.entries(groups)) for (const f of names) groupOf[f] = group;
  const names = Object.keys(fields);
  if (names.some((f) => !groupOf[f])) throw new Error(`${model}: every secure field needs a group`);
  const indexPaths = Object.values(blindIndexes);
  const hiddenPaths = [...indexPaths, TAG];

  schema.add({
    secure: Object.fromEntries(Object.keys(groups).map((g) => [g, { type: String }])),
    ...Object.fromEntries(hiddenPaths.map((p) => [p, { type: String }])),
  });
  for (const p of indexPaths) {
    schema.index({ [p]: 1 }, { unique: true, partialFilterExpression: { [p]: { $type: "string" } } });
  }

  // ── Plaintext ↔ text of one group ──────────────────────────────
  const single = (group) => groups[group].fields.length === 1;

  const groupText = (plain, group) => {
    if (single(group)) return String(plain.get(groups[group].fields[0]) ?? "");
    const all = plain.toObject();
    return JSON.stringify(Object.fromEntries(groups[group].fields.map((f) => [f, all[f]])));
  };
  const groupValues = (group, plaintext) =>
    single(group) ? { [groups[group].fields[0]]: plaintext } : JSON.parse(plaintext);

  // Encrypted columns for one document. An empty text is simply not stored.
  const sealGroups = async (ownerId, id, plain, changed) => {
    if (!ownerId) throw new Error(`${model} ${id} has no owner, so there is no key to encrypt it with`);
    const out = {};
    const keys = {};
    for (const group of changed) {
      const value = groupText(plain, group);
      if (value === "") {
        out[group] = undefined;
        continue;
      }
      const { algorithm } = groups[group];
      keys[algorithm] ??= await getEncryptionKey(ownerId, algorithm);
      out[group] = seal(value, keys[algorithm], labelFor(model, id, group));
    }
    return out;
  };
  // What is stored in `secure`, without the empty groups
  const storedGroups = (secure) =>
    Object.fromEntries(Object.keys(groups).filter((g) => secure?.[g]).map((g) => [g, secure[g]]));

  const indexValues = (plain, changed) => {
    const out = {};
    for (const [field, path] of Object.entries(blindIndexes)) {
      if (changed.includes(groupOf[field])) out[path] = blindIndex(`${model}.${field}`, plain.get(field));
    }
    return out;
  };

  // ── In-memory plaintext of a document ──────────────────────────
  //   plain    the decrypted values
  //   visible  fields the query asked for
  //   loaded   groups that were read from the database
  //   failed   groups that could not be decrypted
  //   saved    text of each group as it is stored now (to spot changes)
  const newState = (state) => ({ visible: new Set(names), loaded: new Set(Object.keys(groups)), failed: new Set(), saved: {}, ...state });
  const getState = (doc) => {
    if (!doc.$locals.secure && doc.isNew) doc.$locals.secure = newState({ plain: new Plain() });
    return doc.$locals.secure;
  };

  for (const field of names) {
    schema
      .virtual(field)
      .get(function () {
        const state = getState(this);
        if (!state?.visible.has(field)) return undefined; // not selected
        if (state.failed.has(groupOf[field])) {
          // A name can be shown as unreadable. Anything else (allergies!) must
          // never silently look empty.
          if (single(groupOf[field])) return UNREADABLE;
          throw new Error(`Stored ${field} could not be decrypted`);
        }
        return state.plain[field]; // not get(): assigning healthProfile.age must be cast
      })
      .set(function (value) {
        const state = getState(this);
        if (!state?.loaded.has(groupOf[field])) {
          throw new Error(`Load ${model}.${field} before changing it`);
        }
        state.plain.set(field, value);
        state.visible.add(field);
        if (single(groupOf[field])) state.failed.delete(groupOf[field]); // replaced
      });
  }

  // ── Saving ─────────────────────────────────────────────────────
  schema.pre("validate", async function () {
    const state = getState(this);
    if (!state) return;
    const toCheck = names.filter((f) => state.loaded.has(groupOf[f]) && !state.failed.has(groupOf[f]));
    if (toCheck.length === 0) return;
    try {
      await state.plain.validate(toCheck);
    } catch (error) {
      if (!error.errors) throw error;
      for (const [path, err] of Object.entries(error.errors)) this.invalidate(path, err.message, err.value, err.kind);
    }
  });

  schema.pre("save", async function () {
    const state = getState(this);
    if (!state) return;
    const texts = {};
    for (const group of Object.keys(groups)) {
      if (state.failed.has(group)) continue; // keep what is stored
      if (!state.loaded.has(group)) continue;
      texts[group] = groupText(state.plain, group);
    }
    const changed = Object.keys(texts).filter((g) => texts[g] !== state.saved[g]);
    if (changed.length === 0) return;

    const ownerDoc = this.get(owner);
    const sealed = await sealGroups(ownerDoc?._id || ownerDoc, this._id, state.plain, changed);

    // The tag covers the whole record, so it is made from what is stored right
    // now (another request or a key rotation may have saved in the meantime)
    // plus these changes.
    let stored = {};
    if (!this.isNew) {
      const current = await this.constructor.collection.findOne({ _id: this._id }, { projection: { secure: 1, [TAG]: 1 } });
      stored = storedGroups(current?.secure);
      const replacesAll = Object.keys(groups).every((g) => changed.includes(g));
      if (current && !replacesAll && !isTagValid(model, this._id, stored, current[TAG])) {
        // A new tag would make the changed value look genuine. Only replacing
        // everything (the author rewrites a post) is allowed.
        logDamaged("tag_failed", model, this._id, "update refused");
        throw new IntegrityError("This record was changed outside the app, so it can't be updated");
      }
      // Save only if the record still has the tag we just read. Otherwise
      // Mongoose throws a DocumentNotFoundError (answered with 409).
      this.$where = { ...this.$where, [TAG]: current?.[TAG] ?? null };
      state.guarded = true;
    }
    this.set(TAG, makeTag(model, this._id, { ...stored, ...sealed }));

    for (const [group, value] of Object.entries(sealed)) this.set(`secure.${group}`, value);
    for (const [path, value] of Object.entries(indexValues(state.plain, changed))) this.set(path, value);
    state.pending = texts;
  });

  const releaseGuard = (doc) => {
    const state = doc?.$locals?.secure;
    if (!state?.guarded) return;
    const { [TAG]: _used, ...rest } = doc.$where;
    doc.$where = Object.keys(rest).length ? rest : undefined;
    state.guarded = false;
  };

  schema.post("save", function () {
    releaseGuard(this);
    const state = getState(this);
    if (!state?.pending) return;
    Object.assign(state.saved, state.pending);
    state.pending = null;
  });
  schema.post("save", function (err, doc, next) {
    releaseGuard(this);
    next(err);
  });

  schema.pre("insertMany", () => {
    throw new Error(`${model}: use create(), insertMany() would skip encryption`);
  });

  // ── Queries: search by blind index, load the encrypted columns ──
  const normalise = (field, value) => new Plain({ [field]: value }).get(field);

  const rewriteFilter = (filter) => {
    const out = {};
    for (const [key, value] of Object.entries(filter)) {
      if (["$and", "$or", "$nor"].includes(key)) {
        out[key] = value.map(rewriteFilter);
      } else if (!groupOf[key.split(".")[0]]) {
        out[key] = value;
      } else if (blindIndexes[key] && typeof value === "string") {
        out[blindIndexes[key]] = blindIndex(`${model}.${key}`, normalise(key, value));
      } else {
        throw new Error(`${model}.${key} is encrypted and can't be searched this way`);
      }
    }
    return out;
  };

  // The fields the caller asked for → what to load, and what to show
  const rewriteProjection = (query) => {
    // select("-phone") is kept by Mongoose as { "-phone": 0 }
    const projection = Object.fromEntries(
      Object.entries(query.projection() || {}).map(([k, v]) => (k.startsWith("-") ? [k.slice(1), 0] : [k, v]))
    );
    const entries = Object.entries(projection).filter(([k]) => !k.startsWith("+") && k !== "_id");
    if (entries.length === 0) return projection._id ? new Set() : new Set(names); // exists() asks for _id only

    const including = entries.some(([, v]) => v);
    const next = Object.fromEntries(Object.entries(projection).filter(([k]) => !groupOf[k.split(".")[0]]));
    const asked = new Set(entries.map(([k]) => k.split(".")[0]).filter((k) => groupOf[k]));
    const visible = new Set(names.filter((f) => asked.has(f) === including));
    // All of `secure` or none of it: the tag can only be checked on the whole.
    // Only the groups that were asked for are decrypted.
    if (including && visible.size) Object.assign(next, { secure: 1, [TAG]: 1 });
    if (!including && !visible.size) next.secure = 0;
    if (including && visible.size && owner !== "_id") next[owner] = 1; // needed to save again
    if (including && Object.keys(next).length === 0) next._id = 1;
    query.projection(next);
    return visible;
  };

  const touchesSecure = (key) => {
    const root = key.split(".")[0];
    return !!groupOf[root] || root === "secure" || hiddenPaths.includes(root);
  };

  schema.pre(QUERIES, { query: true, document: false }, function () {
    this.setQuery(rewriteFilter(this.getFilter()));
    for (const [key, value] of Object.entries(this.getUpdate() || {})) {
      const paths = key.startsWith("$") ? Object.keys(value || {}) : [key];
      const bad = paths.find(touchesSecure);
      if (bad) throw new Error(`${model}.${bad} is encrypted — change it with save(), not an update query`);
    }
    if (Object.keys(this.getOptions().sort || {}).some(touchesSecure)) {
      throw new Error(`${model}: can't sort by an encrypted field`);
    }
    if (READS.includes(this.op)) this.$secureVisible = rewriteProjection(this);
  });

  // ── Decrypting results ─────────────────────────────────────────
  schema.post(READS, { query: true, document: false }, async function (result) {
    const docs = (Array.isArray(result) ? result : [result]).filter((d) => d && typeof d === "object" && d._id);
    if (docs.length === 0) return;
    const lean = !!this.mongooseOptions().lean;
    const visible = this.$secureVisible || new Set(names);
    const loaded = Object.keys(groups).filter((g) => groups[g].fields.some((f) => visible.has(f)));

    // Nothing of a record is decrypted unless its tag is right
    const genuine = new Set(docs);
    if (loaded.length) {
      for (const doc of docs) {
        if (isTagValid(model, doc._id, storedGroups(doc.secure), doc[TAG])) continue;
        genuine.delete(doc);
        logDamaged("tag_failed", model, doc._id, doc[TAG] ? "changed outside the app" : "has no tag");
      }
    }

    const jobs = [...genuine].flatMap((doc) =>
      loaded.filter((group) => doc.secure?.[group]).map((group) => ({
        doc, group, value: doc.secure[group], label: labelFor(model, doc._id, group),
      }))
    );
    const opened = await openAll(jobs);

    const byDoc = new Map(docs.map((doc) => [doc, { values: {}, failed: new Set(genuine.has(doc) ? [] : loaded) }]));
    jobs.forEach(({ doc, group }, i) => {
      const entry = byDoc.get(doc);
      if (opened[i].ok) Object.assign(entry.values, groupValues(group, opened[i].plaintext));
      else entry.failed.add(group);
    });

    for (const [doc, { values, failed }] of byDoc) {
      const plain = new Plain(values);
      if (lean) {
        const plainObject = plain.toObject();
        for (const f of visible) {
          if (failed.has(groupOf[f])) {
            if (!single(groupOf[f])) throw new Error(`Stored ${f} could not be decrypted`);
            doc[f] = UNREADABLE;
          } else doc[f] = plainObject[f];
        }
        delete doc.secure;
        for (const p of hiddenPaths) delete doc[p];
        continue;
      }
      const state = newState({ plain, visible: new Set(visible), loaded: new Set(loaded), failed });
      for (const g of loaded) if (!failed.has(g)) state.saved[g] = groupText(plain, g);
      doc.$locals.secure = state;
    }
  });

  // ── API responses: plaintext fields in, ciphertext out ─────────
  const output = {
    virtuals: { pathsToSkip: ["id"] },
    transform: (_doc, ret) => {
      delete ret.secure;
      for (const p of hiddenPaths) delete ret[p];
      return ret;
    },
  };
  schema.set("toJSON", output);
  schema.set("toObject", output);

  secureModels.push({ model, owner, groups, fields: names, blindIndexes, Plain, sealGroups, indexValues, storedGroups });
}

// Delete the encrypted values of matching records but keep the records
// (orders of a deleted account). Each gets a tag that says "nothing here".
export const eraseSecure = async (Model, filter) => {
  for await (const { _id } of Model.collection.find(filter, { projection: { _id: 1 } })) {
    await Model.collection.updateOne({ _id }, { $unset: { secure: 1 }, $set: { [TAG]: makeTag(Model.modelName, _id, {}) } });
  }
};

// Run once at startup, after the database is connected.
export const checkTags = async () => {
  const users = mongoose.connection.collection("users");
  const tagged = await users.find({ [TAG]: { $exists: true } }, { projection: { secure: 1, [TAG]: 1 } }).limit(20).toArray();
  if (tagged.length === 0) {
    if (await users.findOne({ secure: { $exists: true } }, { projection: { _id: 1 } })) {
      throw new Error('This database has no integrity tags yet. Run "npm run encrypt:data" once, then start again.');
    }
    return;
  }
  if (!tagged.some((u) => isTagValid("User", u._id, u.secure, u[TAG]))) {
    throw new Error("TAG_HMAC_KEY is not the key this database was tagged with. Put the original key back in server/.env.");
  }
};
