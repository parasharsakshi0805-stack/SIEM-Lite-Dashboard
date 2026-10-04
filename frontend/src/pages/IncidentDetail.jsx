import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import api from '../api';
import { ActionButtons, SeverityBadge, StatusPill } from '../components/Shared';
import { describeGeo, formatTime, sourceLabel } from '../components/helpers';
import '../incidents.css';

export default function IncidentDetail({ onChange }) {
  const { id } = useParams();
  const [incident, setIncident] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [assignee, setAssignee] = useState('');
  const [notes, setNotes] = useState('');

  const load = useCallback(() => {
    return api.get(`/incidents/${id}`)
      .then((res) => {
        setIncident(res.data);
        setAssignee(res.data.assignee || '');
        setNotes(res.data.notes || '');
        setError(null);
      })
      .catch((err) => {
        setError(err.response?.status === 404 ? 'This incident does not exist.' : 'Failed to load the incident.');
      });
  }, [id]);

  useEffect(() => { load(); }, [load]);

  // One helper for every change: send it, reload this page, refresh the app-wide counts.
  const save = async (changes) => {
    setBusy(true);
    try {
      await api.patch(`/incidents/${id}`, changes);
      await load();
      await onChange();
    } catch {
      setError('Could not save the change.');
    } finally {
      setBusy(false);
    }
  };

  if (error && !incident) {
    return (
      <div className="page-content">
        <Link to="/incidents" className="back-link">← All incidents</Link>
        <div className="error-banner">{error}</div>
      </div>
    );
  }
  if (!incident) {
    return <div className="loading-container"><div className="spinner"></div><p>Loading incident...</p></div>;
  }

  return (
    <div className="page-content animation-fade-in">
      <Link to="/incidents" className="back-link">← All incidents</Link>
      <div className="dashboard-header">
        <h1 className="dashboard-title">{incident.title}</h1>
      </div>
      {error && <div className="error-banner">{error}</div>}

      <div className="incident-head" style={{ marginBottom: 24 }}>
        <SeverityBadge severity={incident.severity} />
        <StatusPill status={incident.status} />
        <span className="muted">
          {incident.alert_count} alert{incident.alert_count === 1 ? '' : 's'} · first seen {formatTime(incident.first_seen)} · last seen {formatTime(incident.last_seen)}
        </span>
      </div>

      {incident.source_ip && (
        <p className="muted" style={{ marginTop: -12, marginBottom: 24 }}>
          Source <span className="mono">{incident.source_ip}</span>
          {describeGeo(incident.enrichment) && <> · {describeGeo(incident.enrichment)}</>}
        </p>
      )}

      <div className="detail-grid">
        <div className="card">
          <h2 className="card-title">What happened</h2>
          <p className="detail-story">{incident.summary}</p>

          <h2 className="card-title" style={{ marginTop: 28 }}>What to do next</h2>
          <ol className="next-steps">
            {incident.next_steps.map((step, n) => <li key={n}>{step}</li>)}
          </ol>
        </div>

        <div className="card">
          <h2 className="card-title">Handle it</h2>
          <ActionButtons status={incident.status} busy={busy} onAction={(s) => save({ status: s })} />

          <label className="field-label" htmlFor="assignee">Assigned to</label>
          <div className="btn-row">
            <input id="assignee" className="form-control" value={assignee}
                   onChange={(e) => setAssignee(e.target.value)} placeholder="nobody yet" />
            <button type="button" className="btn" disabled={busy} onClick={() => save({ assignee })}>Save</button>
          </div>

          <label className="field-label" htmlFor="notes">Notes</label>
          <textarea id="notes" className="form-control textarea" value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="What did you find? What did you do?" />
          <div style={{ marginTop: 10 }}>
            <button type="button" className="btn" disabled={busy} onClick={() => save({ notes })}>Save notes</button>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <h2 className="card-title">Timeline of alerts</h2>
        <ul className="timeline">
          {incident.alerts.map((a) => (
            <li key={a.id} className={`sev-${a.severity}`}>
              <span className="timeline-time">{formatTime(a.timestamp)}</span>
              <span className="timeline-source">{sourceLabel(a.source)}</span>
              <div style={{ marginTop: 6 }}><SeverityBadge severity={a.severity} /></div>
              <div className="timeline-reason">{a.reason}</div>
            </li>
          ))}
        </ul>
      </div>

      <div className="card">
        <h2 className="card-title">Related log lines ({incident.logs.length})</h2>
        {incident.logs.length === 0 ? (
          <p className="empty-note">No log lines found in this time range.</p>
        ) : (
          <div className="data-table-container">
            <table className="data-table">
              <thead>
                <tr><th>Time</th><th>Source IP</th><th>User</th><th>Host</th><th>Result</th><th>Message</th></tr>
              </thead>
              <tbody>
                {incident.logs.map((l) => (
                  <tr key={l.id}>
                    <td className="muted">{formatTime(l.timestamp)}</td>
                    <td className="mono">{l.source_ip}</td>
                    <td>{l.username || '—'}</td>
                    <td>{l.host || '—'}</td>
                    <td>{l.outcome || '—'}</td>
                    <td className="muted">{l.raw_message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
