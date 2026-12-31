import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import AppLayout from "../components/AppLayout";
import { Card, Badge } from "../components/ui";
import { getKeys, getRotationJob, rotateAllKeys, rotateUserKeys } from "../api/keys";
import "./AdminDashboard.css"; // shared table, stat card and toast styles
import "./KeyManagement.css";

const errorText = (err) => err.response?.data?.message || "Something went wrong. Please try again.";
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const dateText = (iso) =>
  new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

const resultText = ({ reencrypted, unreadable }) =>
  `${plural(reencrypted, "encrypted value")} moved to the new key.` +
  (unreadable ? ` ${plural(unreadable, "damaged value")} could not be read and was left as it is.` : "");

export default function KeyManagement() {
  const [data, setData] = useState(null);
  const [job, setJob] = useState(null);
  const [busyId, setBusyId] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(
    () =>
      getKeys()
        .then((d) => {
          setData(d);
          setJob(d.job);
        })
        .catch((err) => setError(errorText(err))),
    []
  );

  useEffect(() => { load(); }, [load]);

  // While "rotate all" runs on the server, follow its progress
  const running = !!job?.running;
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(async () => {
      try {
        const next = await getRotationJob();
        setJob(next);
        if (!next.running) {
          setMsg(`Rotated ${plural(next.done, "account")}. ${resultText(next)}`);
          if (next.failed) setError(`${plural(next.failed, "account")} could not be rotated. Check the server log.`);
          load();
        }
      } catch {
        // a missed check doesn't matter, the next one will catch up
      }
    }, 1500);
    return () => clearInterval(timer);
  }, [running, load]);

  const rotateOne = async (user) => {
    setMsg("");
    setError("");
    setBusyId(user.id);
    try {
      const result = await rotateUserKeys(user.id);
      setMsg(`New keys for ${user.name}. ${resultText(result)}`);
      await load();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusyId("");
    }
  };

  const rotateAll = async () => {
    if (!window.confirm("Create new keys for every account and re-encrypt their data?")) return;
    setMsg("");
    setError("");
    try {
      setJob(await rotateAllKeys());
    } catch (err) {
      setError(errorText(err));
    }
  };

  const locked = running || !!busyId;

  return (
    <AppLayout>
      <Link to="/admin" className="kk-btn kk-btn--ghost kk-btn--sm">← Admin dashboard</Link>
      <h2 className="kk-page-title">Key management</h2>
      <p className="kk-page-subtitle">
        Every account has its own key pair. Rotating creates a new version and re-encrypts that account&apos;s data with it.
      </p>

      {msg && <div className="kk-toast" role="status">{msg}</div>}
      {error && <div className="kk-keys__error" role="alert">{error}</div>}

      {!data && !error && <Card className="kk-empty">Loading keys…</Card>}

      {data && (
        <>
          <div className="kk-stat-grid">
            <Card className="kk-stat-card"><span className="kk-stat-card__val">{data.summary.accounts}</span><span className="kk-stat-card__label">Accounts</span></Card>
            <Card className="kk-stat-card"><span className="kk-stat-card__val kk-stat-card__val--approved">{data.summary.active}</span><span className="kk-stat-card__label">Active keys</span></Card>
            <Card className="kk-stat-card"><span className="kk-stat-card__val">{data.summary.retired}</span><span className="kk-stat-card__label">Retired keys</span></Card>
          </div>

          <div className="kk-keys__bar">
            <h3 className="kk-section-title">Accounts</h3>
            <button className="kk-btn kk-btn--primary kk-btn--sm" onClick={rotateAll} disabled={locked}>
              {running ? `Rotating ${job.done + job.failed} of ${job.total}…` : "Rotate all keys"}
            </button>
          </div>

          <div className="kk-table-wrap">
            <table className="kk-table">
              <thead><tr><th>Account</th><th>Role</th><th>Key</th><th>Created</th><th>Actions</th></tr></thead>
              <tbody>
                {data.users.map((u) => (
                  <tr key={u.id}>
                    <td className="kk-table__primary">{u.name}<br /><span className="kk-table__small">{u.email}</span></td>
                    <td><Badge variant={u.role === "owner" ? "info" : "default"}>{u.role}</Badge></td>
                    <td>
                      {u.keys.length === 0 && "—"}
                      {u.keys.map((k) => (
                        <div key={k.algorithm} className="kk-keys__version">
                          <span className="kk-table__code">{k.algorithm.toUpperCase()} v{k.version}</span>
                          {k.retired > 0 && <span className="kk-table__small">{k.retired} retired</span>}
                        </div>
                      ))}
                    </td>
                    <td>{u.keys.map((k) => <div key={k.algorithm} className="kk-table__small">{dateText(k.createdAt)}</div>)}</td>
                    <td>
                      <button className="kk-btn kk-btn--secondary kk-btn--sm" onClick={() => rotateOne(u)} disabled={locked} aria-label={`Rotate keys of ${u.name}`}>
                        {busyId === u.id ? "Rotating…" : "Rotate"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </AppLayout>
  );
}
