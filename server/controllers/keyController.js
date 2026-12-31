import asyncHandler from "express-async-handler";
import User from "../models/User.js";
import UserKey from "../models/UserKey.js";
import { rotateUserKeys, rotationJob, startRotateAll } from "../security/rotation.js";
import { assertValidId } from "../utils/validate.js";

// @desc   Every account with its key version. Never returns key material.
// @route  GET /api/admin/keys
// @access Private (admin)
export const getKeys = asyncHandler(async (req, res) => {
  const [users, keys] = await Promise.all([
    User.find().select("name email role").sort({ createdAt: 1 }),
    UserKey.find().select("user algorithm version status createdAt").sort({ version: 1 }).lean(),
  ]);

  const byUser = new Map();
  for (const k of keys) {
    const id = String(k.user);
    if (!byUser.has(id)) byUser.set(id, []);
    byUser.get(id).push(k);
  }

  res.json({
    success: true,
    summary: {
      accounts: users.length,
      active: keys.filter((k) => k.status === "active").length,
      retired: keys.filter((k) => k.status === "retired").length,
    },
    job: rotationJob(),
    users: users.map((u) => {
      const own = byUser.get(String(u._id)) || [];
      const algorithms = [...new Set(own.map((k) => k.algorithm))];
      return {
        id: u._id,
        name: u.name,
        email: u.email,
        role: u.role,
        keys: algorithms.map((algorithm) => {
          const versions = own.filter((k) => k.algorithm === algorithm);
          const newest = versions[versions.length - 1];
          return { algorithm, version: newest.version, createdAt: newest.createdAt, retired: versions.length - 1 };
        }),
      };
    }),
  });
});

// @desc   Progress of "rotate all"
// @route  GET /api/admin/keys/job
// @access Private (admin)
export const getRotationJob = (req, res) => res.json({ success: true, job: rotationJob() });

// @desc   New key pair for one account; re-encrypts everything it owns
// @route  POST /api/admin/keys/:userId/rotate
// @access Private (admin)
export const rotateOne = asyncHandler(async (req, res) => {
  assertValidId(req.params.userId, res, "user id");
  const user = await User.findById(req.params.userId).select("role");
  if (!user) {
    res.status(404);
    throw new Error("User not found");
  }
  if (rotationJob().running) {
    res.status(409);
    throw new Error("All keys are being rotated right now. Try again when that is finished.");
  }
  const result = await rotateUserKeys(user._id, req.user._id);
  res.json({ success: true, ...result });
});

// @desc   Rotate every account's keys in the background
// @route  POST /api/admin/keys/rotate-all
// @access Private (admin)
export const rotateAll = asyncHandler(async (req, res) => {
  const users = await User.find().select("_id").lean();
  if (!startRotateAll(users.map((u) => u._id), req.user._id)) {
    res.status(409);
    throw new Error("Keys are already being rotated");
  }
  res.status(202).json({ success: true, job: rotationJob() });
});
