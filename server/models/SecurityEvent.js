import mongoose from "mongoose";

// The security log the admin sees at /admin/security. It never holds any
// plaintext or keys, only which record is affected.
const securityEventSchema = new mongoose.Schema(
  {
    type: {
      type: String,
      enum: ["tag_failed", "unreadable", "key_rotated", "rotation_failed", "records_tagged"],
      required: true,
    },
    recordType: { type: String, default: "" }, // "Post", "User", …
    record: { type: String, default: "" }, // its id
    detail: { type: String, default: "" },
    admin: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },

    // A damaged record is noticed on every read. With the same `key` that
    // stays one entry, and only the counter goes up.
    key: { type: String },
    count: { type: Number, default: 1 },
    lastSeenAt: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

securityEventSchema.index({ lastSeenAt: -1 });
securityEventSchema.index({ key: 1 }, { unique: true, sparse: true });

export default mongoose.model("SecurityEvent", securityEventSchema);
