// Where the website may run: CLIENT_URL, or several separated by commas
export const clientOrigins = () =>
  String(process.env.CLIENT_URL || "http://localhost:5173")
    .split(",")
    .map((s) => s.trim().replace(/\/$/, ""))
    .filter(Boolean);

// Browsers send the address of the page that makes a request. Other programs
// (Stripe, a cron service) send none, and have no login cookies to misuse.
export const isAllowedOrigin = (origin) => !origin || clientOrigins().includes(origin);
