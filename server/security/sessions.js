import mongoose from "mongoose";
import Session from "../models/Session.js";
import { equalBytes, hmacSha256 } from "../crypto/hmac.js";
import { randomBytes } from "../crypto/random.js";
import { sha256 } from "../crypto/sha256.js";
import { signJwt, TokenError, verifyJwt } from "../crypto/jwt.js";
import { getAuthKey } from "./secrets.js";

// A login is two cookies that page scripts can't read (HttpOnly):
//
//   kk_access    JWT that works for 15 minutes. Sent with every request.
//   kk_session   "<session id>.<random secret>", works for 7 days. Only sent
//                to /api/auth, where it is exchanged for a new kk_access.
//
// Both belong to a Session record, checked on every request. So a stolen JWT
// dies within 15 minutes, and any session can be ended immediately.

const ACCESS_SECONDS = 15 * 60;
const SESSION_DAYS = 7;
const SESSION_MS = SESSION_DAYS * 24 * 60 * 60 * 1000;
const SEEN_EVERY_MS = 60 * 1000; // how often "last active" is saved

const ACCESS_COOKIE = "kk_access";
const SESSION_COOKIE = "kk_session";

const utf8 = new TextEncoder();
const toHex = (bytes) => Buffer.from(bytes).toString("hex");
const sameHex = (a, b) => equalBytes(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
const hashSecret = (secret) => toHex(sha256(utf8.encode(secret)));

// ── Cookies ────────────────────────────────────────────────────────
const cookieOptions = (path) => {
  const sameSite = String(process.env.COOKIE_SAMESITE || "strict").toLowerCase();
  return {
    httpOnly: true,
    // Browsers treat http://localhost as secure, so this works there too
    secure: process.env.COOKIE_SECURE !== "false",
    sameSite: ["strict", "lax", "none"].includes(sameSite) ? sameSite : "strict",
    path,
  };
};
const accessOptions = () => cookieOptions("/");
const sessionOptions = () => cookieOptions("/api/auth");

const readCookie = (headers, name) => {
  for (const part of String(headers.cookie || "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
};

// The cookie outlives the token inside it on purpose. An expired token tells
// us "was logged in, needs a new token"; no cookie at all means "guest".
const setAccessCookie = (res, session, role) => {
  const token = signJwt({ id: String(session.user), role, sid: String(session._id) }, getAuthKey("access token"), ACCESS_SECONDS);
  res.cookie(ACCESS_COOKIE, token, { ...accessOptions(), expires: session.expiresAt });
};

export const clearSessionCookies = (res) => {
  res.clearCookie(ACCESS_COOKIE, accessOptions());
  res.clearCookie(SESSION_COOKIE, sessionOptions());
};

// ── Device ─────────────────────────────────────────────────────────
const userAgentOf = (headers) => String(headers["user-agent"] || "");

// Browser and system, without version numbers: those change with every
// update, which must not log anyone out.
const deviceHash = (headers) =>
  toHex(hmacSha256(getAuthKey("device"), utf8.encode(userAgentOf(headers).replace(/[\d._]+/g, ""))));

const firstMatch = (text, options) => options.find(([pattern]) => pattern.test(text))?.[1];

export const describeDevice = (userAgent) => {
  const browser = firstMatch(userAgent, [
    [/Edg/, "Edge"],
    [/OPR|Opera/, "Opera"],
    [/SamsungBrowser/, "Samsung Internet"],
    [/Firefox|FxiOS/, "Firefox"],
    [/Chrome|CriOS/, "Chrome"],
    [/Safari/, "Safari"],
  ]);
  const system = firstMatch(userAgent, [
    [/Windows/, "Windows"],
    [/Android/, "Android"],
    [/iPhone|iPad/, "iOS"],
    [/Mac OS/, "macOS"],
    [/CrOS/, "ChromeOS"],
    [/Linux/, "Linux"],
  ]);
  if (!browser && !system) return "Unknown device";
  return `${browser || "Unknown browser"}${system ? ` on ${system}` : ""}`;
};

// ── Starting and checking a session ────────────────────────────────
export const startSession = async (req, res, user) => {
  const secret = toHex(randomBytes(32));
  const session = await Session.create({
    user: user._id,
    secretHash: hashSecret(secret),
    deviceHash: deviceHash(req.headers),
    device: describeDevice(userAgentOf(req.headers)),
    expiresAt: new Date(Date.now() + SESSION_MS),
  });
  setAccessCookie(res, session, user.role);
  res.cookie(SESSION_COOKIE, `${session._id}.${secret}`, { ...sessionOptions(), expires: session.expiresAt });
  return session;
};

// The session of a request or socket handshake.
//   null                          no cookie: a guest
//   throws TokenError (expired)   ask /api/auth/refresh for a new token
//   throws TokenError             not valid (any more)
export const authenticate = async (headers) => {
  const token = readCookie(headers, ACCESS_COOKIE);
  if (!token) return null;
  const claims = verifyJwt(token, getAuthKey("access token"));

  const session = await Session.findOne({ _id: claims.sid, user: claims.id, expiresAt: { $gt: new Date() } });
  if (!session) throw new TokenError("This session has ended");
  if (!sameHex(session.deviceHash, deviceHash(headers))) {
    console.warn(`[SESSION] token of session ${session._id} used from another device — refused`);
    throw new TokenError("This session belongs to another device");
  }

  if (Date.now() - session.lastSeenAt.getTime() > SEEN_EVERY_MS) {
    Session.updateOne({ _id: session._id }, { $set: { lastSeenAt: new Date() } }).catch(() => {});
  }
  return session;
};

// The session that the long-lived cookie belongs to, or null
export const findSessionByCookie = async (headers) => {
  const [id, secret] = (readCookie(headers, SESSION_COOKIE) || "").split(".");
  if (!secret || !mongoose.isValidObjectId(id)) return null;
  const session = await Session.findOne({ _id: id, expiresAt: { $gt: new Date() } });
  return session && sameHex(session.secretHash, hashSecret(secret)) ? session : null;
};

// New 15-minute token for an existing session. `session` comes from
// findSessionByCookie; false means it was used from another device.
export const renewAccess = async (req, res, session, role) => {
  if (!sameHex(session.deviceHash, deviceHash(req.headers))) {
    // Somebody has the secret too. End it for both.
    console.warn(`[SESSION] session ${session._id} used from another device — ended`);
    await endSessions({ _id: session._id });
    return false;
  }
  session.lastSeenAt = new Date();
  await Session.updateOne({ _id: session._id }, { $set: { lastSeenAt: session.lastSeenAt } });
  setAccessCookie(res, session, role);
  return true;
};

// ── Ending sessions ────────────────────────────────────────────────
// Live connections check the login only when they start, so they have to be
// closed too. utils/realtime.js registers itself here.
let closeConnections = () => {};
export const onSessionsEnded = (handler) => {
  closeConnections = handler;
};

// → how many were ended
export const endSessions = async (filter) => {
  const ids = (await Session.find(filter).select("_id").lean()).map((s) => String(s._id));
  if (ids.length === 0) return 0;
  await Session.deleteMany({ _id: { $in: ids } });
  closeConnections(ids);
  return ids.length;
};

// Every session of a user, except one if given
export const endUserSessions = (user, except = null) =>
  endSessions(except ? { user, _id: { $ne: except } } : { user });
