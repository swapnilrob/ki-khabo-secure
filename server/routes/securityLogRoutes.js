import express from "express";
import { getSecurityLog } from "../controllers/securityLogController.js";
import { protect, authorize } from "../middleware/authMiddleware.js";

const router = express.Router();

router.get("/", protect, authorize("admin"), getSecurityLog);

export default router;
