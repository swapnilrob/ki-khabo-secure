import mongoose from "mongoose";
import secureFields from "../security/secureFields.js";

// A community post (M2-4): text, a picture, or both. Liked and commented on
// through the shared Like/Comment models (targetType "post").
const postSchema = new mongoose.Schema(
  {
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    imageUrl: { type: String, default: "" }, // "/api/images/<id>"
    editedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

postSchema.plugin(secureFields, {
  model: "Post",
  owner: "user",
  fields: {
    text: { type: String, trim: true, maxlength: [1000, "A post can be at most 1000 characters"], default: "" },
  },
  groups: { text: { algorithm: "ecc", fields: ["text"] } },
});

postSchema.index({ user: 1, createdAt: -1 });

export default mongoose.model("Post", postSchema);
