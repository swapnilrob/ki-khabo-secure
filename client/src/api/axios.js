import axios from "axios";
import { setSignedIn } from "./session";

const baseURL = import.meta.env.VITE_API_URL || "http://localhost:5000/api";

// withCredentials: send the login cookies along with every request
const api = axios.create({ baseURL, withCredentials: true });

// The access token works for 15 minutes; this gets the next one. Requests
// that fail at the same moment share a single refresh.
let refreshing = null;
export const refreshSession = () => {
  refreshing ??= axios
    .post(`${baseURL}/auth/refresh`, {}, { withCredentials: true })
    .finally(() => { refreshing = null; });
  return refreshing;
};

api.interceptors.response.use(
  (res) => res,
  async (err) => {
    const { config, response } = err;
    // A 401 from the login form only means "wrong password"
    if (response?.status !== 401 || config.url === "/auth/login") throw err;

    if (!config.retried) {
      try {
        await refreshSession();
      } catch (refreshError) {
        // Offline is not the same as logged out
        if (refreshError.response?.status !== 401) throw err;
        return endSession(err);
      }
      return api({ ...config, retried: true });
    }
    return endSession(err);
  }
);

// Logged out elsewhere or expired: back to the login page
const endSession = (err) => {
  setSignedIn(false);
  if (window.location.pathname !== "/login") window.location.href = "/login";
  throw err;
};

export default api;
