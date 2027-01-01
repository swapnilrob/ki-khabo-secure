import express from "express";
import {
  registerUser,
  registerOwner,
  login,
  getMe,
  updateMe,
  forgotPassword,
  resetPassword,
  deleteMe,
  verifyOtp,
  resendOtp,
  refresh,
  logout,
  getSessions,
  deleteSession,
  deleteOtherSessions,
} from "../controllers/authController.js";
import { protect } from "../middleware/authMiddleware.js";

const router = express.Router();

router.post("/register", registerUser);
router.post("/register-owner", registerOwner);
router.post("/login", login);
router.post("/verify-otp", verifyOtp);
router.post("/resend-otp", resendOtp);
router.post("/refresh", refresh);
router.post("/logout", logout);
router.route("/sessions").get(protect, getSessions).delete(protect, deleteOtherSessions);
router.delete("/sessions/:id", protect, deleteSession);
router.post("/forgot-password", forgotPassword);
router.post("/reset-password/:token", resetPassword);
router.route("/me").get(protect, getMe).put(protect, updateMe).delete(protect, deleteMe);

export default router;