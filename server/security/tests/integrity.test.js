import test from "node:test";
import assert from "node:assert/strict";

process.env.TAG_HMAC_KEY = "ab".repeat(32);
const { makeTag, isTagValid } = await import("../integrity.js");

const id = "65f0c0ffee0000000000abcd";
const secure = { comment: "ecc.k1.AAAA", ownerReply: "ecc.k1.BBBB" };
const tag = makeTag("Review", id, secure);

test("a tag fits its own record, whatever the order of the groups", () => {
  assert.match(tag, /^[0-9a-f]{64}$/);
  assert.ok(isTagValid("Review", id, secure, tag));
  assert.ok(isTagValid("Review", id, { ownerReply: secure.ownerReply, comment: secure.comment }, tag));
  assert.ok(isTagValid("Review", id, { ...secure, other: undefined }, tag)); // empty groups don't count
});

test("a tag fits nothing else", () => {
  const fails = (model, recordId, values, t = tag) => assert.equal(isTagValid(model, recordId, values, t), false);
  fails("Post", id, secure);
  fails("Review", "65f0c0ffee0000000000abce", secure);
  fails("Review", id, { ...secure, comment: "ecc.k1.AAAB" });
  fails("Review", id, { comment: secure.comment }); // one removed
  fails("Review", id, { ...secure, extra: "x" }); // one added
  fails("Review", id, { comment: secure.ownerReply, ownerReply: secure.comment }); // swapped
  fails("Review", id, {});
  fails("Review", id, undefined);
});

test("a missing, shortened, longer or changed tag is refused", () => {
  const other = (tag[0] === "0" ? "1" : "0") + tag.slice(1);
  for (const t of [undefined, null, "", tag.slice(0, 63), `${tag}0`, other, {}]) {
    assert.equal(isTagValid("Review", id, secure, t), false);
  }
});

test("records without encrypted values have a tag too", () => {
  const empty = makeTag("Post", id, {});
  assert.ok(isTagValid("Post", id, undefined, empty));
  assert.equal(isTagValid("Post", id, { text: "ecc.k1.AAAA" }, empty), false);
});
