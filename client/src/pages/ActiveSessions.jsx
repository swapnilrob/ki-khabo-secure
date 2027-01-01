import { useCallback, useEffect, useState } from "react";
import AppLayout from "../components/AppLayout";
import { Badge, Card } from "../components/ui";
import { endOtherSessions, endSession, getSessions } from "../api/auth";
import "./ActiveSessions.css";

const when = (date) => new Date(date).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

// Every device that is logged in to this account, for all roles
export default function ActiveSessions() {
  const [sessions, setSessions] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState({ text: "", type: "" });

  const load = useCallback(
    () =>
      getSessions()
        .then(setSessions)
        .catch((err) => setMsg({ text: err.response?.data?.message || "Could not load your sessions", type: "error" })),
    []
  );
  useEffect(() => { load(); }, [load]);

  const run = async (action, done) => {
    setBusy(true);
    setMsg({ text: "", type: "" });
    try {
      await action();
      setMsg({ text: done, type: "ok" });
    } catch (err) {
      setMsg({ text: err.response?.data?.message || "That didn't work. Please try again.", type: "error" });
    }
    await load();
    setBusy(false);
  };

  const others = (sessions || []).filter((s) => !s.current).length;

  return (
    <AppLayout>
      <h2 className="kk-page-title">Active sessions</h2>
      <p className="kk-page-subtitle">Devices that are logged in to your account. A session ends after 7 days.</p>

      {msg.text && <div className={msg.type === "error" ? "kk-error" : "kk-sessions__ok"}>{msg.text}</div>}

      {sessions && (
        <Card>
          <ul className="kk-sessions">
            {sessions.map((s) => (
              <li key={s.id} className="kk-sessions__item">
                <div>
                  <div className="kk-sessions__device">
                    {s.device} {s.current && <Badge variant="success">This device</Badge>}
                  </div>
                  <div className="kk-sessions__meta">
                    Logged in {when(s.createdAt)} · last active {when(s.lastSeenAt)}
                  </div>
                </div>
                {!s.current && (
                  <button
                    className="kk-btn kk-btn--outline kk-btn--sm"
                    disabled={busy}
                    onClick={() => run(() => endSession(s.id), `${s.device} has been logged out.`)}
                  >
                    Log out
                  </button>
                )}
              </li>
            ))}
          </ul>
          {others > 0 && (
            <button
              className="kk-btn kk-btn--danger kk-btn--sm kk-sessions__all"
              disabled={busy}
              onClick={() => run(endOtherSessions, "Every other device has been logged out.")}
            >
              Log out all other devices
            </button>
          )}
        </Card>
      )}
    </AppLayout>
  );
}
