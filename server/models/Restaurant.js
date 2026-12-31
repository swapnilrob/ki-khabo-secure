import mongoose from "mongoose";
import secureFields from "../security/secureFields.js";

const restaurantSchema = new mongoose.Schema(
  {
    owner: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      unique: true,
    },
    businessName: { type: String, required: true, trim: true },
    phone: { type: String, required: true },
    address: { type: String, required: true },
    city: { type: String, required: true },

    // GeoJSON — Noman needs this for Google Maps (M1-1)
    location: {
      type: { type: String, enum: ["Point"], default: "Point" },
      coordinates: { type: [Number], default: [0, 0] }, // [longitude, latitude]
    },

    cuisineTypes: [{ type: String }],
    openingHours: { type: String, default: "" },
    priceRange: { type: String, enum: ["$", "$$", "$$$"], default: "$$" },

    // Featured picture shown on Discover cards and the restaurant page
    // ("/api/images/<id>", uploaded by the owner)
    coverImage: { type: String, default: "" },

    // Admin verification — Common Workflow 2
    status: {
      type: String,
      enum: ["pending", "approved", "rejected"],
      default: "pending",
    },
    rejectionReason: { type: String, default: "" },
    reviewedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    reviewedAt: { type: Date },

    averageRating: { type: Number, default: 0 },
    totalReviews: { type: Number, default: 0 },
    isActive: { type: Boolean, default: true },
  },
  { timestamps: true }
);

restaurantSchema.index({ location: "2dsphere" });

// The licence number is the owner's private document. The rest of a
// restaurant's profile is public, so it stays readable and searchable.
restaurantSchema.plugin(secureFields, {
  model: "Restaurant",
  owner: "owner",
  fields: { tradeLicenseNo: { type: String, required: true, trim: true } },
  groups: { tradeLicenseNo: { algorithm: "rsa", fields: ["tradeLicenseNo"] } },
  blindIndexes: { tradeLicenseNo: "tradeLicenseIndex" },
});

export default mongoose.model("Restaurant", restaurantSchema);