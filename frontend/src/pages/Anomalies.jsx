import { useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api';
import { ActionButtons, SeverityBadge, StatusPill } from '../components/Shared';
import { describeGeo, formatTime, severityRank, sourceLabel } from '../components/helpers';
import '../incidents.css';

export default function Anomalies({ anomalies, onChange }) {
  const [statusFilter, setStatusFilter] = useState('open');
  const [busyId, setBusyId] = useState(null);

  const shown = anomalies.filter((a) => statusFilter === 'all' || a.status === statusFilter);
  // Worst first, then by score, then newest.
  const ranked = [...shown].sort((a, b) =>
    severityRank(b.severity) - severityRank(a.severity) ||
    b.score - a.score ||
    new Date(b.timestamp) - new Date(a.timestamp));

  const open = anomalies.filter((a) => a.status === 'open');
  const uniqueIps = new Set(open.map((a) => a.source_ip)).size;
  const latest = open.length > 0 ? formatTime(open[0].timestamp) : '—';

  const stats = [
    { label: 'Open alerts', value: open.length, color: '#FF3366' },
    { label: 'Unique source IPs (open)', value: uniqueIps, color: '#00E5FF' },
    { label: 'Most recent open alert', value: latest, color: '#F8FAFC', small: true },
  ];

  const act = async (id, status) => {
    setBusyId(id);
    try {
      await api.patch(`/anomalies/${id}`, { status });
      await onChange();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="page-content animation-fade-in">
      <div className="dashboard-header">
        <h1 className="dashboard-title">Alerts</h1>
      </div>
      <p className="muted" style={{ marginTop: -8, marginBottom: 20 }}>
        Every alert from every detector. To read them as one story, open <Link to="/incidents" className="mono">Incidents</Link>.
      </p>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '16px', marginBottom: '20px' }}>
        {stats.map((s) => (
          <div key={s.label} className="card" style={{ borderColor: `${s.color}44` }}>
            <div style={{ fontSize: '1rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>{s.label}</div>
            <div style={{ fontSize: s.small ? '1.3rem' : '3rem', fontWeight: 700, color: s.color, lineHeight: 1.1 }}>
              {s.value}
            </div>
          </div>
        ))}
      </div>

      <div className="tables-grid">
        <div className="card">
          <div className="filters-bar">
            <label htmlFor="status-filter" style={{ display: 'none' }}>Filter by status</label>
            <select id="status-filter" className="form-control" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
              <option value="all">All</option>
            </select>
          </div>

          {ranked.length === 0 ? (
            <p className="empty-note">No alerts match this filter.</p>
          ) : (
            <div className="data-table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th><th>Source IP</th><th>Severity</th><th>Detector</th>
                    <th>Why it was flagged</th><th>Status</th><th></th>
                  </tr>
                </thead>
                <tbody>
                  {ranked.map((a) => (
                    <tr key={a.id}>
                      <td className="muted">{formatTime(a.timestamp)}</td>
                      <td className="mono">
                        {a.source_ip}
                        {describeGeo(a.details?.geo) && (
                          <div className="muted" style={{ fontSize: 12, fontFamily: 'inherit' }}>{describeGeo(a.details.geo)}</div>
                        )}
                      </td>
                      <td><SeverityBadge severity={a.severity} /></td>
                      <td className="muted">{sourceLabel(a.source)}</td>
                      <td>
                        {a.reason}
                        {a.incident_id && (
                          <> <Link to={`/incidents/${a.incident_id}`} className="mono">(incident #{a.incident_id})</Link></>
                        )}
                      </td>
                      <td><StatusPill status={a.status} /></td>
                      <td><ActionButtons status={a.status} busy={busyId === a.id} onAction={(s) => act(a.id, s)} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
