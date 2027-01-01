import mongoose from "mongoose";
import secureFields from "../security/secureFields.js";

// One message in the chat between a customer and the restaurant about an
// order or reservation.
const orderMessageSchema = new mongoose.Schema(
  {
    order: { type: mongoose.Schema.Types.ObjectId, ref: "Order", required: true },
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, // who wrote it
    from: { type: String, enum: ["customer", "restaurant"], required: true },
    readAt: { type: Date, default: null }, // when the other side opened it
  },
  { timestamps: true }
);

// Encrypted with the key of the person who wrote it
orderMessageSchema.plugin(secureFields, {
  model: "OrderMessage",
  owner: "user",
  fields: {
    text: {
      type: String,
      required: [true, "Write a message first"],
      trim: true,
      maxlength: [500, "A message can be at most 500 characters"],
    },
  },
  groups: { text: { algorithm: "ecc", fields: ["text"] } },
});

orderMessageSchema.index({ order: 1, createdAt: 1 });
orderMessageSchema.index({ user: 1, createdAt: -1 });

export default mongoose.model("OrderMessage", orderMessageSchema);
