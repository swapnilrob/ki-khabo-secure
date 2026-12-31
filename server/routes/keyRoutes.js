import express from "express";
import { getKeys, getRotationJob, rotateAll, rotateOne } from "../controllers/keyController.js";
import { protect, authorize } from "../middleware/authMiddleware.js";

const router = express.Router();

router.use(protect, authorize("admin"));

router.get("/", getKeys);
router.get("/job", getRotationJob);
router.post("/rotate-all", rotateAll);
router.post("/:userId/rotate", rotateOne);

export default router;
