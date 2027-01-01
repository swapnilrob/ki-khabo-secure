import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import AppLayout from "../components/AppLayout";
import { Card, Badge } from "../components/ui";
import { getSecurityLog } from "../api/keys";
import "./AdminDashboard.css"; // shared table, stat card and filter styles
import "./KeyManagement.css";

const TYPES = {
  tag_failed: { label: "Changed record", variant: "danger" },
  unreadable: { label: "Unreadable data", variant: "danger" },
  rotation_failed: { label: "Rotation failed", variant: "danger" },
  key_rotated: { label: "Keys rotated", variant: "success" },
  records_tagged: { label: "Records tagged", variant: "info" },
};

const dateText = (iso) =>
  new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

export default function SecurityLog() {
  const [type, setType] = useState("");
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let alive = true;
    getSecurityLog(type)
      .then((d) => {
        if (!alive) return;
        setData(d);
        setError("");
      })
      .catch((err) => alive && setError(err.response?.data?.message || "Could not load the security log"));
    return () => { alive = false; };
  }, [type, reload]);

  return (
    <AppLayout>
      <Link to="/admin" className="kk-btn kk-btn--ghost kk-btn--sm">← Admin dashboard</Link>
      <h2 className="kk-page-title">Security log</h2>
      <p className="kk-page-subtitle">
        Records that were changed outside the app, data that could not be decrypted, and key rotations.
      </p>

      {error && <div className="kk-keys__error" role="alert">{error}</div>}
      {!data && !error && <Card className="kk-empty">Loading the log…</Card>}

      {data && (
        <>
          <div className="kk-stat-grid">
            <Card className="kk-stat-card"><span className="kk-stat-card__val">{data.totals.tag_failed}</span><span className="kk-stat-card__label">Changed records</span></Card>
            <Card className="kk-stat-card"><span className="kk-stat-card__val">{data.totals.unreadable}</span><span className="kk-stat-card__label">Unreadable values</span></Card>
            <Card className="kk-stat-card"><span className="kk-stat-card__val">{data.totals.key_rotated}</span><span className="kk-stat-card__label">Key rotations</span></Card>
          </div>

          <div className="kk-admin-filters">
            {["", ...Object.keys(TYPES)].map((t) => (
              <button key={t} className={`kk-btn kk-btn--sm ${type === t ? "kk-btn--primary" : "kk-btn--secondary"}`} onClick={() => setType(t)}>
                {t ? TYPES[t].label : "All"}
              </button>
            ))}
            <button className="kk-btn kk-btn--outline kk-btn--sm" onClick={() => setReload(reload + 1)}>Refresh</button>
          </div>

          {data.events.length === 0 ? (
            <Card className="kk-empty">Nothing here.</Card>
          ) : (
            <div className="kk-table-wrap">
              <table className="kk-table">
                <thead><tr><th>Event</th><th>Record</th><th>Details</th><th>Times seen</th><th>Last seen</th></tr></thead>
                <tbody>
                  {data.events.map((e) => (
                    <tr key={e.id}>
                      <td><Badge variant={TYPES[e.type].variant}>{TYPES[e.type].label}</Badge></td>
                      <td className="kk-table__primary">{e.recordType || "—"}{e.record && <><br /><span className="kk-table__code">{e.record}</span></>}</td>
                      <td>{e.detail}{e.admin && <><br /><span className="kk-table__small">by {e.admin}</span></>}</td>
                      <td>{e.count}</td>
                      <td className="kk-table__small">{dateText(e.lastSeenAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </AppLayout>
  );
}
