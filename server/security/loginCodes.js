import LoginCode from "../models/LoginCode.js";
import { equalBytes, hmacSha256 } from "../crypto/hmac.js";
import { randomBetween } from "../crypto/primes.js";
import { randomBytes } from "../crypto/random.js";
import { loginCodeEmail } from "../utils/emailTemplates.js";
import sendEmail, { maskEmail } from "../utils/sendEmail.js";
import { getAuthKey } from "./secrets.js";

// Second step of logging in: a 6-digit code sent to the account's email.
//
// Six digits are only a million possibilities, so the limits matter as much as
// the code: 5 tries per code, 15 wrong tries an hour per account.

const CODE_MINUTES = 5;
const MAX_ATTEMPTS = 5;
const MAX_SENDS = 3; // the first email and two resends
const RESEND_SECONDS = 60;
const MAX_UNUSED_PER_HOUR = 10;
const MAX_WRONG_PER_HOUR = 15;

const problem = (status, message, restart = false) => Object.assign(new Error(message), { status, restart });
const LOGIN_AGAIN = "This code has expired. Please log in again.";

// The id is hashed along with the code, so equal codes look different in the
// database. The key stops anyone with a copy from trying all million codes.
const hashCode = (id, code) =>
  Buffer.from(hmacSha256(getAuthKey("login code"), new TextEncoder().encode(`${id}|${code}`))).toString("hex");

const newCode = () => String(randomBetween(0n, 999_999n)).padStart(6, "0");
const expiry = () => new Date(Date.now() + CODE_MINUTES * 60 * 1000);

const deliver = async (user, code) => {
  const show = process.env.SHOW_OTP_CODES === "true" && process.env.NODE_ENV !== "production";
  if (show) console.log(`[LOGIN CODE] ${user.email} → ${code}`);
  if (show && user.email.endsWith("@test.com")) return; // demo accounts have no inbox

  const tpl = loginCodeEmail(user.name, code, CODE_MINUTES);
  const sent = await sendEmail({ to: user.email, subject: tpl.subject, html: tpl.html });
  if (!sent && !show) {
    console.error("[LOGIN CODE] not sent. Check EMAIL_USER and EMAIL_PASS, or set SHOW_OTP_CODES=true on your own computer.");
    throw problem(503, "We couldn't email your login code. Please try logging in again in a minute.");
  }
};

const describe = (id, user) => ({
  challengeId: id,
  sentTo: maskEmail(user.email),
  expiresIn: CODE_MINUTES * 60,
  resendIn: RESEND_SECONDS,
});

// Call this once the password was right → what the client needs to ask for
// the code
export const sendLoginCode = async (user) => {
  const lastHour = { user: user._id, createdAt: { $gt: new Date(Date.now() - 60 * 60 * 1000) } };
  const recent = await LoginCode.find(lastHour).select("attempts").lean();
  const wrong = recent.reduce((sum, c) => sum + c.attempts, 0);
  if (recent.length >= MAX_UNUSED_PER_HOUR || wrong >= MAX_WRONG_PER_HOUR) {
    throw problem(429, "Too many login attempts. Please try again in an hour.");
  }

  // Only the newest code works
  await LoginCode.updateMany({ user: user._id }, { $set: { expiresAt: new Date() } });
  const id = Buffer.from(randomBytes(16)).toString("hex");
  const code = newCode();
  await LoginCode.create({ _id: id, user: user._id, codeHash: hashCode(id, code), sentAt: new Date(), expiresAt: expiry() });
  await deliver(user, code);
  return describe(id, user);
};

const isId = (id) => typeof id === "string" && /^[0-9a-f]{32}$/.test(id);

// → the id of the user who may now log in. Throws if the code is wrong.
export const checkLoginCode = async (id, code) => {
  if (!isId(id)) throw problem(400, LOGIN_AGAIN, true);
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) throw problem(400, "Enter the 6-digit code");

  // Counted before checking, in one step: many guesses sent at the same
  // moment can't get past the limit
  const login = await LoginCode.findOneAndUpdate(
    { _id: id, expiresAt: { $gt: new Date() }, attempts: { $lt: MAX_ATTEMPTS } },
    { $inc: { attempts: 1 } },
    { returnDocument: "after" }
  );
  if (!login) throw problem(400, LOGIN_AGAIN, true);

  if (!equalBytes(Buffer.from(login.codeHash, "hex"), Buffer.from(hashCode(id, code), "hex"))) {
    const left = MAX_ATTEMPTS - login.attempts;
    if (left === 0) throw problem(400, "Too many wrong codes. Please log in again.", true);
    throw problem(400, `Wrong code. ${left} ${left === 1 ? "try" : "tries"} left.`);
  }

  // Works once: of two requests with the right code, one deletes the record
  const { deletedCount } = await LoginCode.deleteOne({ _id: id, codeHash: login.codeHash });
  if (deletedCount === 0) throw problem(400, LOGIN_AGAIN, true);
  return login.user;
};

// Email a new code for the same login. Wrong tries so far still count.
// `findUser` turns the user id into the account.
export const resendLoginCode = async (id, findUser) => {
  if (!isId(id)) throw problem(400, LOGIN_AGAIN, true);
  const code = newCode();
  const login = await LoginCode.findOneAndUpdate(
    {
      _id: id,
      expiresAt: { $gt: new Date() },
      attempts: { $lt: MAX_ATTEMPTS },
      sends: { $lt: MAX_SENDS },
      sentAt: { $lte: new Date(Date.now() - RESEND_SECONDS * 1000) },
    },
    { $set: { codeHash: hashCode(id, code), sentAt: new Date(), expiresAt: expiry() }, $inc: { sends: 1 } },
    { returnDocument: "after" }
  );
  if (!login) {
    const existing = await LoginCode.findOne({ _id: id, expiresAt: { $gt: new Date() } }).lean();
    if (!existing) throw problem(400, LOGIN_AGAIN, true);
    if (existing.sends >= MAX_SENDS) throw problem(429, "No more codes can be sent for this login. Please log in again.", true);
    throw problem(429, "Please wait a minute before asking for another code.");
  }
  const user = await findUser(login.user);
  if (!user) throw problem(400, LOGIN_AGAIN, true);
  await deliver(user, code);
  return describe(id, user);
};

export const deleteLoginCodes = (user) => LoginCode.deleteMany({ user });
