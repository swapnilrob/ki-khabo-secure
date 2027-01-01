import mongoose from "mongoose";
import secureFields from "../security/secureFields.js";
import { SOCIAL_TARGETS } from "./Like.js";

// A comment on a review or a public food list (M2-4).
const commentSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    targetType: { type: String, enum: SOCIAL_TARGETS, required: true },
    target: { type: mongoose.Schema.Types.ObjectId, required: true },
  },
  { timestamps: true }
);

commentSchema.plugin(secureFields, {
  model: "Comment",
  owner: "user",
  fields: {
    text: {
      type: String,
      required: [true, "Comment text is required"],
      trim: true,
      maxlength: [500, "Comment cannot exceed 500 characters"],
    },
  },
  groups: { text: { algorithm: "ecc", fields: ["text"] } },
});

commentSchema.index({ targetType: 1, target: 1, createdAt: 1 });

export default mongoose.model("Comment", commentSchema);
