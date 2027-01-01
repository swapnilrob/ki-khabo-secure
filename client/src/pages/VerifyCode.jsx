import { useEffect, useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import Navbar from "../components/Navbar";
import { resendLoginCode } from "../api/auth";
import { useAuth } from "../context/AuthContext";
import "../components/AuthStyles.css";

const clock = (seconds) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;

// Second step of logging in: the 6-digit code from the email. Login and
// registration come here with { challengeId, sentTo, expiresIn, resendIn }.
export default function VerifyCode() {
  const { state } = useLocation();
  const { user } = useAuth();
  if (user) return <Navigate to="/dashboard" replace />;
  if (!state?.challengeId) return <Navigate to="/login" replace />;
  return <CodeForm challenge={state} />;
}

function CodeForm({ challenge }) {
  const { verifyCode } = useAuth();
  const navigate = useNavigate();
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [times, setTimes] = useState(() => ({
    expires: Date.now() + challenge.expiresIn * 1000,
    resend: Date.now() + challenge.resendIn * 1000,
  }));
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const secondsUntil = (time) => Math.max(0, Math.ceil((time - now) / 1000));
  const expiresIn = secondsUntil(times.expires);
  const resendIn = secondsUntil(times.resend);

  const showError = (err, fallback) => {
    const { message, restart } = err.response?.data || {};
    // This login is over: back to the password, with the reason
    if (restart) navigate("/login", { replace: true, state: { message } });
    else setError(message || fallback);
  };

  const submit = async () => {
    setNotice("");
    if (code.length !== 6) return setError("Enter the 6-digit code");
    setError("");
    setBusy(true);
    try {
      await verifyCode(challenge.challengeId, code);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setCode("");
      showError(err, "Could not check the code. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  const resend = async () => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const next = await resendLoginCode(challenge.challengeId);
      setTimes({ expires: Date.now() + next.expiresIn * 1000, resend: Date.now() + next.resendIn * 1000 });
      setCode("");
      setNotice("A new code is on its way. The old one no longer works.");
    } catch (err) {
      showError(err, "Could not send a new code. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="kk-app">
      <Navbar />
      <div className="kk-auth-page">
        <div className="kk-auth-card">
          <h2>Check your email</h2>
          <p className="kk-auth-subtitle">We sent a 6-digit code to {challenge.sentTo}</p>

          {error && <div className="kk-error">{error}</div>}
          {notice && <div className="kk-auth-success">{notice}</div>}

          <div className="kk-input-group">
            <label htmlFor="code">Login code</label>
            <input
              id="code"
              className="kk-input kk-auth-code"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              placeholder="000000"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              onKeyDown={(e) => e.key === "Enter" && submit()}
            />
          </div>

          <button className="kk-btn kk-btn--primary kk-auth-full" onClick={submit} disabled={busy}>
            {busy ? "Please wait…" : "Log in"}
          </button>
          <button className="kk-btn kk-btn--ghost kk-auth-full" onClick={resend} disabled={busy || resendIn > 0}>
            {resendIn > 0 ? `Send a new code in ${clock(resendIn)}` : "Send a new code"}
          </button>

          <p className="kk-auth-note">
            {expiresIn > 0 ? `The code expires in ${clock(expiresIn)}.` : "The code has expired. Please log in again."}
          </p>
          <div className="kk-auth-footer">
            <Link to="/login">Back to log in</Link>
          </div>
        </div>
      </div>
    </div>
  );
}
