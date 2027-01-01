import mongoose from "mongoose";

// A login that has passed the password check and is waiting for the emailed
// code. Kept for an hour, longer than the code works, to count the attempts.
const loginCodeSchema = new mongoose.Schema(
  {
    _id: { type: String }, // random, so it can't be guessed
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    codeHash: { type: String, required: true }, // keyed hash, never the code
    attempts: { type: Number, default: 0 },
    sends: { type: Number, default: 1 },
    sentAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true }
);

loginCodeSchema.index({ createdAt: 1 }, { expireAfterSeconds: 60 * 60 });

export default mongoose.model("LoginCode", loginCodeSchema);
