import mongoose from "mongoose";

// One key pair of one user. Rotation adds a new version; older versions stay,
// marked "retired", so nothing encrypted earlier can become unreadable.
const userKeySchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    algorithm: { type: String, required: true }, // "rsa" (and "ecc" later)
    version: { type: Number, required: true, min: 1 },
    status: { type: String, enum: ["active", "retired"], default: "active" },

    publicKey: { type: String, required: true },
    // Encrypted with the master RSA key, which is never in the database
    wrappedPrivateKey: { type: String, required: true },

    rotatedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
    retiredAt: { type: Date, default: null },
  },
  { timestamps: true }
);

// Also stops two requests from creating the same version at the same time
userKeySchema.index({ user: 1, algorithm: 1, version: 1 }, { unique: true });

export default mongoose.model("UserKey", userKeySchema);
