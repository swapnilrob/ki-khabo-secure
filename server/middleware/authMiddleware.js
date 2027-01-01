import asyncHandler from "express-async-handler";
import User from "../models/User.js";
import { TokenError } from "../crypto/jwt.js";
import { authenticate, clearSessionCookies } from "../security/sessions.js";

// Who sent this request? Sets req.session and req.user, or throws a TokenError.
const loadUser = async (req) => {
  const session = await authenticate(req.headers);
  if (!session) return false;
  const user = await User.findById(session.user);
  if (!user) throw new TokenError("User no longer exists");
  req.session = session;
  req.user = user;
  return true;
};

export const protect = asyncHandler(async (req, res, next) => {
  let found;
  try {
    found = await loadUser(req);
  } catch (err) {
    if (!(err instanceof TokenError)) throw err;
    res.status(401);
    throw new Error(`Not authorized — ${err.message}`);
  }
  if (!found) {
    res.status(401);
    throw new Error("Not authorized — please log in");
  }
  if (!req.user.isActive) {
    res.status(403);
    throw new Error("This account has been deactivated");
  }
  next();
});

// For public pages that show a little more to someone who is logged in
export const optionalAuth = asyncHandler(async (req, res, next) => {
  try {
    await loadUser(req);
    if (req.user && !req.user.isActive) req.user = undefined;
  } catch (err) {
    if (!(err instanceof TokenError)) throw err;
    if (err.expired) {
      // Still logged in, only the token is old. Answering as if they were a
      // guest would be wrong, so let the client renew it and ask again.
      res.status(401);
      throw new Error("Not authorized — token expired");
    }
    clearSessionCookies(res); // ended elsewhere: carry on as a guest
  }
  next();
});

export const authorize = (...roles) => {
  const check = (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      res.status(403);
      return next(
        new Error(`Access denied — '${req.user.role}' role cannot use this route`)
      );
    }
    next();
  };
  check.roles = roles; // read by security/tests/access.test.js
  return check;
};

// M3-1 / M3-2 (Mostahid) — gates the AI Nutrition Assistant and AI Food
// Image Recognition, both Premium-only per the feature spec. Must run after
// `protect`. An expired premiumExpiry counts as not-premium even if the
// isPremium flag hasn't been flipped back by a cleanup job yet.
export const requirePremium = (req, res, next) => {
  const user = req.user;
  const active = user?.isPremium && (!user.premiumExpiry || user.premiumExpiry > new Date());
  if (!active) {
    res.status(403);
    return next(new Error("This feature requires an active Premium subscription"));
  }
  next();
};
