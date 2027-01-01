import asyncHandler from "express-async-handler";
import SecurityEvent from "../models/SecurityEvent.js";

const TYPES = SecurityEvent.schema.path("type").enumValues;

// @desc   Newest security events, and how many there are of each type
// @route  GET /api/admin/security-log?type=
// @access Private (admin)
export const getSecurityLog = asyncHandler(async (req, res) => {
  const filter = TYPES.includes(req.query.type) ? { type: req.query.type } : {};
  const [events, totals] = await Promise.all([
    SecurityEvent.find(filter).sort({ lastSeenAt: -1 }).limit(200).populate("admin", "name"),
    SecurityEvent.aggregate([{ $group: { _id: "$type", n: { $sum: 1 } } }]),
  ]);
  res.json({
    success: true,
    totals: Object.fromEntries(TYPES.map((t) => [t, totals.find((row) => row._id === t)?.n || 0])),
    events: events.map((e) => ({
      id: e._id,
      type: e.type,
      recordType: e.recordType,
      record: e.record,
      detail: e.detail,
      admin: e.admin?.name || null,
      count: e.count,
      firstSeenAt: e.createdAt,
      lastSeenAt: e.lastSeenAt,
    })),
  });
});
