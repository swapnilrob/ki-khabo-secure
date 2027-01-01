import express from "express";
import { createPost, updatePost, deletePost, getUserPosts } from "../controllers/postController.js";
import { protect, authorize, optionalAuth } from "../middleware/authMiddleware.js";

const router = express.Router();

router.post("/", protect, authorize("user"), createPost);
router.get("/user/:userId", optionalAuth, getUserPosts);
router.put("/:id", protect, authorize("user"), updatePost);
router.delete("/:id", protect, authorize("user"), deletePost);

export default router;
