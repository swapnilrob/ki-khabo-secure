import asyncHandler from "express-async-handler";
import Order from "../models/Order.js";
import OrderMessage from "../models/OrderMessage.js";
import Restaurant from "../models/Restaurant.js";
import notify from "../utils/notify.js";
import { emitToRestaurant, emitToUser } from "../utils/realtime.js";
import { assertValidId, cleanString } from "../utils/validate.js";

const MAX_LENGTH = 500;
const MAX_PER_MINUTE = 20;
const CLOSED = ["rejected", "cancelled"];

// The order, and which side of it the logged-in account is on. Anyone else
// gets the same answer as for an order that doesn't exist.
const loadOrder = async (req, res) => {
  assertValidId(req.params.id, res, "order id");
  const order = await Order.findById(req.params.id).select("user restaurant type status");
  const restaurant = order && (await Restaurant.findById(order.restaurant).select("owner businessName"));
  let side = null;
  if (order?.user.equals(req.user._id)) side = "customer";
  else if (restaurant?.owner.equals(req.user._id)) side = "restaurant";
  if (!side) {
    res.status(404);
    throw new Error("Order not found");
  }
  return { order, restaurant, side };
};

const publicMessage = (m, side) => ({
  id: m._id,
  text: m.text,
  from: m.from,
  mine: m.from === side,
  createdAt: m.createdAt,
});

// @desc   Messages of one order, oldest first. Marks the other side's as read.
// @route  GET /api/orders/:id/messages
// @access Private (the customer, or the owner of the restaurant)
export const getOrderMessages = asyncHandler(async (req, res) => {
  const { order, side } = await loadOrder(req, res);
  const messages = await OrderMessage.find({ order: order._id }).sort({ createdAt: -1 }).limit(200);
  await OrderMessage.updateMany({ order: order._id, from: { $ne: side }, readAt: null }, { $set: { readAt: new Date() } });
  res.json({
    success: true,
    closed: CLOSED.includes(order.status),
    messages: messages.reverse().map((m) => publicMessage(m, side)),
  });
});

// @desc   Send a message about an order
// @route  POST /api/orders/:id/messages   { text }
// @access Private (the customer, or the owner of the restaurant)
export const sendOrderMessage = asyncHandler(async (req, res) => {
  const text = cleanString(req.body.text);
  if (!text || text.length > MAX_LENGTH) {
    res.status(400);
    throw new Error(text ? `A message can be at most ${MAX_LENGTH} characters` : "Write a message first");
  }
  const { order, restaurant, side } = await loadOrder(req, res);
  if (CLOSED.includes(order.status)) {
    res.status(400);
    throw new Error(`This ${order.type} was ${order.status}, so its chat is closed`);
  }
  const since = new Date(Date.now() - 60 * 1000);
  if ((await OrderMessage.countDocuments({ user: req.user._id, createdAt: { $gte: since } })) >= MAX_PER_MINUTE) {
    res.status(429);
    throw new Error("You're sending messages too quickly. Wait a moment.");
  }

  // One notification until the other side opens the chat, not one per message
  const alreadyWaiting = await OrderMessage.exists({ order: order._id, from: side, readAt: null });
  const message = await OrderMessage.create({ order: order._id, user: req.user._id, from: side, text });
  res.status(201).json({ success: true, message: publicMessage(message, side) });

  // Live: only says that there is something new. Each side then loads the
  // text through the API, where its access is checked.
  const event = { orderId: String(order._id), from: side };
  emitToUser(order.user, "order:message", event);
  emitToRestaurant(order.restaurant, "order:message", event);

  const receiver = side === "customer" ? restaurant?.owner : order.user;
  const sender = side === "customer" ? req.user.name : restaurant.businessName;
  if (!alreadyWaiting && receiver) {
    notify({
      userId: receiver,
      type: "order_message",
      title: "New message",
      message: `${sender} sent a message about ${side === "customer" ? "their" : "your"} ${order.type}.`,
      link: side === "customer" ? "/owner/orders" : "/app/orders",
    });
  }
});
