import { createContext, useContext, useEffect, useState } from "react";
import api from "../api/axios";
import { isSignedIn, setSignedIn } from "../api/session";
import { disconnectSocket, SESSION_CLOSED } from "../realtime/socket";

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [restaurant, setRestaurant] = useState(null);
  // Only "loading" when there is a saved session to restore
  const [loading, setLoading] = useState(isSignedIn);

  // Restore the session when the page is refreshed
  useEffect(() => {
    if (!isSignedIn()) return;
    api
      .get("/auth/me")
      .then(({ data }) => {
        setUser(data.user);
        setRestaurant(data.restaurant || null);
      })
      .catch(() => {}) // api/axios.js deals with an ended session
      .finally(() => setLoading(false));
  }, []);

  // The server closed the live connection: this device was probably logged
  // out from another one. Any request finds out, and goes to the login page.
  useEffect(() => {
    const check = () => { api.get("/auth/me").catch(() => {}); };
    window.addEventListener(SESSION_CLOSED, check);
    return () => window.removeEventListener(SESSION_CLOSED, check);
  }, []);

  const saveSession = (data) => {
    disconnectSocket(); // it may still be connected as another account
    setSignedIn(true);
    setUser(data.user);
    setRestaurant(data.restaurant || null);
    return data.user;
  };

  // Logging in and registering only start a login. They return what the code
  // page needs; verifyCode finishes it.
  const login = async (email, password) => {
    const { data } = await api.post("/auth/login", { email, password });
    return data;
  };

  const verifyCode = async (challengeId, code) => {
    const { data } = await api.post("/auth/verify-otp", { challengeId, code });
    return saveSession(data);
  };

  const registerUser = async (payload) => {
    const { data } = await api.post("/auth/register", payload);
    return data;
  };

  const registerOwner = async (payload) => {
    const { data } = await api.post("/auth/register-owner", payload);
    return data;
  };

  // Forgot-password link → new password → logged straight in
  const resetPassword = async (token, password) => {
    const { data } = await api.post(`/auth/reset-password/${token}`, { password });
    return saveSession(data);
  };

  // Changing the password signs out every other device
  const changePassword = async (currentPassword, password) => {
    const { data } = await api.put("/auth/me", { currentPassword, password });
    setUser(data.user);
    return data.user;
  };

  const deleteAccount = async (password) => {
    disconnectSocket(); // before the server closes it
    await api.delete("/auth/me", { data: { password } });
    forgetUser();
  };

  const forgetUser = () => {
    setSignedIn(false);
    disconnectSocket(); // stop live updates for the old account
    setUser(null);
    setRestaurant(null);
  };

  // Only the server can remove the cookies. If it can't be reached, stay
  // logged in rather than pretend.
  const logout = async () => {
    disconnectSocket();
    await api.post("/auth/logout");
    forgetUser();
  };

  // M1-3 — called after PUT /auth/me so the cached user reflects new
  // dietary preferences/allergies without a full page refresh.
  const updateUser = (updatedUser) => setUser(updatedUser);

  return (
    <AuthContext.Provider
      value={{
        user,
        restaurant,
        loading,
        login,
        verifyCode,
        registerUser,
        registerOwner,
        logout,
        updateUser,
        resetPassword,
        changePassword,
        deleteAccount,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

// The hook lives next to its provider on purpose (imported app-wide)
// eslint-disable-next-line react-refresh/only-export-components
export const useAuth = () => useContext(AuthContext);