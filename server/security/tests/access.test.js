// Who may use which route? This reads every route the server registers, so a
// new route without a login check makes the test fail until it is either
// protected or added to the public list on purpose.
//
//   npm run test:access
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import mongoose from "mongoose";

mongoose.set("autoCreate", false); // no database needed here
mongoose.set("autoIndex", false);
const { protect, optionalAuth, requirePremium } = await import("../../middleware/authMiddleware.js");

// Anyone may use these without logging in
const PUBLIC = new Set([
  "POST /api/auth/register",
  "POST /api/auth/register-owner",
  "POST /api/auth/login",
  "POST /api/auth/verify-otp",
  "POST /api/auth/resend-otp",
  "POST /api/auth/refresh", // needs the session cookie
  "POST /api/auth/logout",
  "POST /api/auth/forgot-password",
  "POST /api/auth/reset-password/:token", // needs the emailed token
  "GET /api/meal-planner/reminders/run", // needs CRON_SECRET
  "POST /api/meal-planner/reminders/run",
  "GET /api/restaurants/",
  "GET /api/reviews/restaurant/:restaurantId",
  "GET /api/reviews/dish/:dishId",
  "GET /api/dishes/restaurant/:restaurantId",
  "GET /api/dishes/restaurant/:restaurantId/for-you",
  "GET /api/dishes/:id",
  "GET /api/discover/restaurants",
  "GET /api/discover/filters",
  "GET /api/follows/:userId/followers",
  "GET /api/follows/:userId/following",
  "GET /api/food-lists/",
  "GET /api/food-lists/user/:userId",
  "GET /api/food-lists/:id", // private lists are checked in the controller
  "GET /api/restaurant-follows/:restaurantId",
  "GET /api/social/:targetType/:targetId/comments",
  "GET /api/users/:userId/profile",
  "GET /api/subscription/plans",
  "GET /api/images/:id",
  "GET /api/posts/user/:userId",
]);

// Any logged-in account may use these, whatever its role
const ANY_ROLE = new Set([
  "GET /api/auth/me",
  "PUT /api/auth/me",
  "DELETE /api/auth/me", // the controller allows food-seekers only
  "GET /api/auth/sessions",
  "DELETE /api/auth/sessions",
  "DELETE /api/auth/sessions/:id",
  "GET /api/notifications/",
  "PATCH /api/notifications/read-all",
  "PATCH /api/notifications/:id/read",
  "DELETE /api/notifications/:id",
  "POST /api/images/", // the controller checks the role per kind of picture
  "PATCH /api/reviews/:id/flag",
]);

// The routers and their addresses, as server.js registers them
const serverCode = fs.readFileSync(new URL("../../server.js", import.meta.url), "utf8");
const files = Object.fromEntries([...serverCode.matchAll(/import (\w+) from "\.\/(routes\/\w+\.js)"/g)].map((m) => [m[1], m[2]]));
const mounts = [...serverCode.matchAll(/app\.use\("(\/api\/[\w-]+(?:\/[\w-]+)*)", (\w+)\)/g)].map((m) => ({ base: m[1], file: files[m[2]] }));

const routes = [];
for (const { base, file } of mounts) {
  const { default: router } = await import(`../../${file}`);
  const before = []; // router.use(…) checks registered so far
  for (const layer of router.stack) {
    if (!layer.route) {
      before.push(layer.handle);
      continue;
    }
    for (const { method, handle } of layer.route.stack) {
      const name = `${method.toUpperCase()} ${base}${layer.route.path}`;
      let route = routes.find((r) => r.name === name);
      if (!route) routes.push((route = { name, checks: [...before] }));
      route.checks.push(handle);
    }
  }
}
const rolesOf = (route) => route.checks.find((c) => c.roles)?.roles;

test("every router in server.js was read", () => {
  assert.equal(mounts.length, Object.keys(files).length);
  assert.ok(mounts.every((m) => m.file));
  assert.ok(routes.length > 100, `only ${routes.length} routes found`);
});

test("only the routes on the public list work without logging in", () => {
  const open = routes.filter((r) => !r.checks.includes(protect)).map((r) => r.name);
  assert.deepEqual(open.sort(), [...PUBLIC].sort());
});

test("every other route names the roles that may use it", () => {
  const anyRole = routes.filter((r) => r.checks.includes(protect) && !rolesOf(r)).map((r) => r.name);
  assert.deepEqual(anyRole.sort(), [...ANY_ROLE].sort());
});

test("the login check always runs before the role and Premium checks", () => {
  for (const { name, checks } of routes) {
    const login = checks.indexOf(protect);
    for (const [i, check] of checks.entries()) {
      if (check.roles || check === requirePremium) assert.ok(login !== -1 && login < i, name);
    }
    assert.ok(!(checks.includes(protect) && checks.includes(optionalAuth)), name);
  }
});

test("admin routes are for admins only, and admin appears nowhere else", () => {
  for (const route of routes) {
    const roles = rolesOf(route) || [];
    if (route.name.includes(" /api/admin")) assert.deepEqual(roles, ["admin"], route.name);
    else assert.ok(!roles.includes("admin"), route.name);
  }
});

// A summary for the report and the demo
test.after(() => {
  const count = (role) => routes.filter((r) => rolesOf(r)?.includes(role)).length;
  console.log(
    `${routes.length} routes: ${PUBLIC.size} public, ${ANY_ROLE.size} any account, ` +
      `${count("user")} user, ${count("owner")} owner, ${count("admin")} admin`
  );
});
