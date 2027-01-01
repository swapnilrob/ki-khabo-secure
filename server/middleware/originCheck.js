import { isAllowedOrigin } from "../utils/origins.js";

// Browsers attach cookies by themselves, so another website could try to make
// a visitor's browser send us a request (CSRF). SameSite cookies stop that;
// this is the second lock, and the only one when COOKIE_SAMESITE=none.
export const originCheck = (req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method) || isAllowedOrigin(req.headers.origin)) return next();
  res.status(403);
  next(new Error("Requests from this website are not allowed"));
};
