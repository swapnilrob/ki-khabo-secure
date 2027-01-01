import { useEffect, useRef, useSyncExternalStore } from "react";
import { io } from "socket.io-client";
import { refreshSession } from "../api/axios";
import { isSignedIn } from "../api/session";

// One shared Socket.io connection for live order tracking and notifications.
// It logs in with the same cookie as the REST API, so the server knows which
// user / restaurant rooms to put it in.

// VITE_API_URL is ".../api" — the socket server lives on the same host
const API_URL = import.meta.env.VITE_API_URL || "http://localhost:5000/api";
const SOCKET_URL = API_URL.replace(/\/api\/?$/, "");

let socket = null;
let connected = false;
const listeners = new Set();

// Window event: the server ended this connection on purpose
export const SESSION_CLOSED = "kk:session-closed";

const setConnected = (value) => {
  if (connected === value) return;
  connected = value;
  listeners.forEach((fn) => fn());
};

// Returns the live socket for the current login, or null when logged out.
// (AuthContext disconnects it when someone logs in or out.)
export const getSocket = () => {
  if (!isSignedIn()) {
    disconnectSocket();
    return null;
  }
  if (socket) return socket;

  const current = io(SOCKET_URL, {
    withCredentials: true,
    // Render's free tier can take ~30 s to wake up; keep trying quietly
    reconnectionDelayMax: 10000,
  });
  socket = current;
  let renewed = false;
  current.on("connect", () => {
    renewed = false;
    setConnected(true);
  });
  current.on("disconnect", (reason) => {
    setConnected(false);
    if (reason === "io server disconnect") window.dispatchEvent(new Event(SESSION_CLOSED));
  });
  current.on("connect_error", () => {
    setConnected(false);
    // `active` means it retries by itself (server unreachable). Otherwise the
    // server said no: most likely the 15-minute token ran out.
    if (current.active || renewed) return;
    renewed = true;
    refreshSession()
      .then(() => { if (socket === current) current.connect(); })
      .catch(() => {});
  });
  return current;
};

export const disconnectSocket = () => {
  if (socket) {
    socket.removeAllListeners();
    socket.disconnect();
  }
  socket = null;
  setConnected(false);
};

const subscribe = (fn) => {
  listeners.add(fn);
  return () => listeners.delete(fn);
};

// true while the live connection is up — drives the "● Live" badges
export const useSocketConnected = () => useSyncExternalStore(subscribe, () => connected);

// Run `handler` whenever the server emits `event`. The latest handler is
// always used, so callers don't need to memoise it.
export const useSocketEvent = (event, handler) => {
  const ref = useRef(handler);
  useEffect(() => { ref.current = handler; });

  useEffect(() => {
    const s = getSocket();
    if (!s) return undefined;
    const fn = (payload) => ref.current(payload);
    s.on(event, fn);
    return () => s.off(event, fn);
  }, [event]);
};
