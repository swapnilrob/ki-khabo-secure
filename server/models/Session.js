import mongoose from "mongoose";

// One logged-in browser. Deleting the record logs that browser out at once,
// even if it still holds a valid token.
const sessionSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },

    // Only hashes: a copy of the database can't be used to take over a login
    secretHash: { type: String, required: true },
    deviceHash: { type: String, required: true },

    device: { type: String, default: "Unknown device" }, // "Chrome on Windows"
    lastSeenAt: { type: Date, default: Date.now },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true }
);

// MongoDB removes expired sessions by itself
sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export default mongoose.model("Session", sessionSchema);
