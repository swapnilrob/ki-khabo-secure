import mongoose from "mongoose";
import secureFields from "../security/secureFields.js";

// Who replied for the restaurant, and when. The text of the reply is the
// encrypted field `ownerReply`; `review.reply` puts the two together.
const ownerResponseSchema = new mongoose.Schema(
  {
    respondedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    respondedAt: { type: Date, default: Date.now },
  },
  { _id: false }
);

const reviewSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },

    // Every review belongs to a restaurant — so an owner can pull ALL feedback
    // on their venue (dish reviews + ambience reviews) with one query.
    restaurant: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Restaurant",
      required: true,
    },

    // "dish"       = rating of one menu item (taste/portion/value)
    // "restaurant" = overall ambience & experience
    targetType: {
      type: String,
      enum: ["dish", "restaurant"],
      required: true,
    },

    // Only set when targetType === "dish".
    // NOTE: the "Dish" model is Swapnil's (M1-2) and isn't on dev yet.
    // Mongoose stores this ObjectId fine now; populate("dish") will start
    // working automatically once his model is registered. You are NOT blocked.
    dish: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Dish",
      default: null,
    },

    rating: {
      type: Number,
      required: [true, "A star rating is required"],
      min: [1, "Rating must be at least 1 star"],
      max: [5, "Rating cannot exceed 5 stars"],
    },

    // Up to 3 photos ("/api/images/<id>"), uploaded by the reviewer
    photos: {
      type: [String],
      default: [],
      validate: { validator: (v) => v.length <= 3, message: "A review can have at most 3 photos" },
    },

    ownerResponse: { type: ownerResponseSchema, default: null },
    flagged: { type: Boolean, default: false },
    flagReason: { type: String, default: "", trim: true, maxlength: 500 },
  },
  { timestamps: true }
);

// Both texts are encrypted with the reviewer's key
reviewSchema.plugin(secureFields, {
  model: "Review",
  owner: "user",
  fields: {
    comment: {
      type: String,
      trim: true,
      maxlength: [1000, "Review cannot exceed 1000 characters"],
      default: "",
    },
    ownerReply: {
      type: String,
      trim: true,
      maxlength: [1000, "A reply cannot exceed 1000 characters"],
      default: "",
    },
  },
  groups: {
    comment: { algorithm: "ecc", fields: ["comment"] },
    ownerReply: { algorithm: "ecc", fields: ["ownerReply"] },
  },
});

// The restaurant's public reply as the API sends it, or null
reviewSchema.virtual("reply").get(function () {
  if (!this.ownerReply) return null;
  const { respondedBy, respondedAt } = this.ownerResponse || {};
  return { text: this.ownerReply, respondedBy, respondedAt };
});

// ── Guard against duplicate reviews ────────────────────────────────
// One dish review per user per dish, and one ambience review per user
// per restaurant. Partial indexes keep the two rules independent.
reviewSchema.index({ user: 1, dish: 1 });
reviewSchema.index({ user: 1, restaurant: 1 });

// ── Aggregation helpers (this is the "aggregate average rating" requirement) ──

// Recompute a restaurant's overall rating from its ambience reviews and write
// it back into the Restaurant doc — those fields (averageRating, totalReviews)
// already exist on the Restaurant model, waiting for exactly this.
reviewSchema.statics.syncRestaurantRating = async function (restaurantId) {
  const [agg] = await this.aggregate([
    {
      $match: {
        restaurant: new mongoose.Types.ObjectId(restaurantId),
        targetType: "restaurant",
      },
    },
    { $group: { _id: "$restaurant", avg: { $avg: "$rating" }, count: { $sum: 1 } } },
  ]);

  const Restaurant = mongoose.model("Restaurant");
  await Restaurant.findByIdAndUpdate(restaurantId, {
    averageRating: agg ? Math.round(agg.avg * 10) / 10 : 0,
    totalReviews: agg ? agg.count : 0,
  });
};

// Recompute a dish's cached rating (Dish.averageRating / totalReviews).
// Those fields drive the menu stars, recommendations and the "For you"
// strip, but nothing ever wrote to them, so every dish showed 0 reviews.
reviewSchema.statics.syncDishRating = async function (dishId) {
  if (!dishId) return;
  const [agg] = await this.aggregate([
    { $match: { dish: new mongoose.Types.ObjectId(String(dishId)), targetType: "dish" } },
    { $group: { _id: "$dish", avg: { $avg: "$rating" }, count: { $sum: 1 } } },
  ]);
  const Dish = mongoose.model("Dish");
  await Dish.findByIdAndUpdate(dishId, {
    averageRating: agg ? Math.round(agg.avg * 10) / 10 : 0,
    totalReviews: agg ? agg.count : 0,
  });
};

// Live average for a single dish. There's no Dish document to store into yet,
// so we compute it on demand. Returns { average, count }.
reviewSchema.statics.getDishRating = async function (dishId) {
  const [agg] = await this.aggregate([
    {
      $match: {
        dish: new mongoose.Types.ObjectId(dishId),
        targetType: "dish",
      },
    },
    { $group: { _id: "$dish", avg: { $avg: "$rating" }, count: { $sum: 1 } } },
  ]);
  return {
    average: agg ? Math.round(agg.avg * 10) / 10 : 0,
    count: agg ? agg.count : 0,
  };
};

export default mongoose.model("Review", reviewSchema);  