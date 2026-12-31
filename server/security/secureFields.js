import mongoose from "mongoose";
import { openAll, seal } from "./envelope.js";
import { getEncryptionKey } from "./keyStore.js";
import { blindIndex } from "./blindIndex.js";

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
// In MongoDB only `secure.<group>` (ciphertext) and the blind indexes exist.
// The plaintext fields are virtuals, so Mongoose has no way to save them.
//
// Reading: find/findOne/findOneAndUpdate, populate and .lean() all decrypt.
// Writing: only create() and save(). Update queries on these fields throw.
// NOT covered: aggregate() — leave `secure` out of what it returns.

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

  schema.add({
    secure: Object.fromEntries(Object.keys(groups).map((g) => [g, { type: String }])),
    ...Object.fromEntries(indexPaths.map((p) => [p, { type: String }])),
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
    for (const [group, value] of Object.entries(sealed)) this.set(`secure.${group}`, value);
    for (const [path, value] of Object.entries(indexValues(state.plain, changed))) this.set(path, value);
    state.pending = texts;
  });

  schema.post("save", function () {
    const state = getState(this);
    if (!state?.pending) return;
    Object.assign(state.saved, state.pending);
    state.pending = null;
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
    if (entries.length === 0) return new Set(names);

    const including = entries.some(([, v]) => v);
    const next = Object.fromEntries(Object.entries(projection).filter(([k]) => !groupOf[k.split(".")[0]]));
    const asked = new Set(entries.map(([k]) => k.split(".")[0]).filter((k) => groupOf[k]));
    const visible = new Set(names.filter((f) => asked.has(f) === including));
    for (const group of Object.keys(groups)) {
      const wanted = groups[group].fields.some((f) => visible.has(f));
      if (including && wanted) next[`secure.${group}`] = 1;
      if (!including && !wanted) next[`secure.${group}`] = 0;
    }
    if (including && visible.size && owner !== "_id") next[owner] = 1; // needed to save again
    if (including && Object.keys(next).length === 0) next._id = 1;
    query.projection(next);
    return visible;
  };

  const touchesSecure = (key) => {
    const root = key.split(".")[0];
    return !!groupOf[root] || root === "secure" || indexPaths.includes(root);
  };

  schema.pre(QUERIES, { query: true, document: false }, function () {
    this.setQuery(rewriteFilter(this.getFilter()));
    for (const [key, value] of Object.entries(this.getUpdate() || {})) {
      const paths = key.startsWith("$") ? Object.keys(value || {}) : [key];
      const bad = key !== "$unset" && paths.find(touchesSecure);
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

    const jobs = docs.flatMap((doc) =>
      loaded.filter((group) => doc.secure?.[group]).map((group) => ({
        doc, group, value: doc.secure[group], label: labelFor(model, doc._id, group),
      }))
    );
    const opened = await openAll(jobs);

    const byDoc = new Map(docs.map((doc) => [doc, { values: {}, failed: new Set() }]));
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
        for (const p of indexPaths) delete doc[p];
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
      for (const p of indexPaths) delete ret[p];
      return ret;
    },
  };
  schema.set("toJSON", output);
  schema.set("toObject", output);

  secureModels.push({ model, owner, groups, fields: names, blindIndexes, Plain, sealGroups, indexValues });
}
