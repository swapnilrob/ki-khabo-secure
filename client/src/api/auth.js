import api from "./axios";

// M1-3 — save name/location/dietaryPreferences/allergies for the logged-in user
export const updateProfile = (payload) =>
  api.put("/auth/me", payload).then((r) => r.data);

// Always answers the same way (doesn't reveal whether the email has an account)
export const requestPasswordReset = (email) =>
  api.post("/auth/forgot-password", { email }).then((r) => r.data);

// Devices that are logged in to this account
export const getSessions = () => api.get("/auth/sessions").then((r) => r.data.sessions);
export const endSession = (id) => api.delete(`/auth/sessions/${id}`).then((r) => r.data);
export const endOtherSessions = () => api.delete("/auth/sessions").then((r) => r.data);

// Email another login code for the same login
export const resendLoginCode = (challengeId) =>
  api.post("/auth/resend-otp", { challengeId }).then((r) => r.data);
