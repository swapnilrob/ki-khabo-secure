import api from "./axios";

// Admin key management (CSE447)
export const getKeys = () => api.get("/admin/keys").then((r) => r.data);
export const getRotationJob = () => api.get("/admin/keys/job").then((r) => r.data.job);
export const rotateUserKeys = (userId) => api.post(`/admin/keys/${userId}/rotate`).then((r) => r.data);
export const rotateAllKeys = () => api.post("/admin/keys/rotate-all").then((r) => r.data.job);
export const getSecurityLog = (type) =>
  api.get("/admin/security-log", { params: type ? { type } : {} }).then((r) => r.data);
