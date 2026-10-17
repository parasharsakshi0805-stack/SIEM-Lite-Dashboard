import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import api from '../api';
import { ActionButtons, SeverityBadge, StatusPill, MitreTag, CopyButton } from '../components/Shared';
import { describeGeo, formatTime, formatTimeAgo, sourceLabel, exportToJSON } from '../components/helpers';
import AiBriefing from '../components/AiBriefing';
import { 
  ArrowLeft, 
  ShieldAlert, 
  Globe, 
  Clock, 
  Download, 
  ShieldBan, 
  CheckCircle2, 
  ShieldCheck,
  Terminal,
  Activity
} from 'lucide-react';
import '../incidents.css';

export default function IncidentDetail({ onChange }) {
  const { id } = useParams();
  const [incident, setIncident] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [assignee, setAssignee] = useState('');
  const [notes, setNotes] = useState('');
  const [ipBlocked, setIpBlocked] = useState(false);
  const [logSearch, setLogSearch] = useState('');

  const load = useCallback(() => {
    return api.get(`/incidents/${id}`)
      .then((res) => {
        setIncident(res.data);
        setAssignee(res.data.assignee || '');
        setNotes(res.data.notes || '');
        setError(null);
      })
      .catch((err) => {
        setError(err.response?.status === 404 ? 'This incident record does not exist.' : 'Failed to load incident telemetry.');
      });
  }, [id]);

  useEffect(() => { load(); }, [load]);

  const save = async (changes) => {
    setBusy(true);
    try {
      await api.patch(`/incidents/${id}`, changes);
      await load();
      await onChange();
    } catch {
      setError('Could not update incident attributes.');
    } finally {
      setBusy(false);
    }
  };

  const handleSimulateBlock = () => {
    setIpBlocked(true);
    setTimeout(() => {
      save({ notes: (notes ? notes + '\n' : '') + `[AUTOMATED CONTAINMENT] Simulated boundary block enacted on IP: ${incident.source_ip}` });
    }, 500);
  };

  const handleExportDossier = () => {
    exportToJSON(`incident_${id}_investigation_dossier`, incident);
  };

  if (error && !incident) {
    return (
      <div className="page-content animation-fade-in">
        <Link to="/incidents" className="back-link">
          <ArrowLeft size={14} />
          <span>Return to Incidents Hub</span>
        </Link>
        <div className="error-banner">{error}</div>
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="loading-container">
        <div className="soc-loader">
          <div className="radar-spinner"></div>
          <Activity size={32} className="loader-center-icon" />
        </div>
        <p className="loading-text">RECONSTRUCTING ATTACK TIMELINE...</p>
      </div>
    );
  }

  const filteredLogs = (incident.logs || []).filter(l => {
    if (!logSearch) return true;
    const q = logSearch.toLowerCase();
    return (l.raw_message || '').toLowerCase().includes(q) ||
           (l.source_ip || '').toLowerCase().includes(q) ||
           (l.username || '').toLowerCase().includes(q);
  });

  return (
    <div className="page-content animation-fade-in">
      {/* Back Link */}
      <Link to="/incidents" className="back-link">
        <ArrowLeft size={14} />
        <span>Return to Incidents Hub</span>
      </Link>

      {/* Header Card */}
      <div className="card" style={{ marginBottom: 24, padding: '24px 28px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 16 }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10, flexWrap: 'wrap' }}>
              <SeverityBadge severity={incident.severity} />
              <StatusPill status={incident.status} />
              <MitreTag text={incident.title} eventType={incident.summary} />
              <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>INCIDENT #{incident.id}</span>
            </div>
            <h1 style={{ fontSize: 26, color: 'var(--text-primary)', marginBottom: 8 }}>
              {incident.title}
            </h1>
            <p style={{ color: 'var(--text-secondary)', fontSize: 14, maxWidth: 880 }}>
              {incident.summary}
            </p>
          </div>
          <div className="btn-row">
            <button type="button" className="btn" onClick={handleExportDossier}>
              <Download size={14} />
              <span>Export Dossier</span>
            </button>
            <ActionButtons status={incident.status} busy={busy} onAction={(s) => save({ status: s })} />
          </div>
        </div>

        {/* Adversary & Telemetry Strip */}
        <div 
          style={{ 
            display: 'flex', 
            gap: 24, 
            flexWrap: 'wrap', 
            marginTop: 20, 
            paddingTop: 18, 
            borderTop: '1px solid var(--border-color)',
            fontSize: 13,
            color: 'var(--text-secondary)'
          }}
        >
          {incident.source_ip && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Globe size={15} color="var(--accent-cyan)" />
              <span>Adversary:</span>
              <span className="mono" style={{ color: 'var(--accent-cyan)', fontWeight: 700 }}>{incident.source_ip}</span>
              <CopyButton text={incident.source_ip} label="" />
              {describeGeo(incident.enrichment) && <span>· {describeGeo(incident.enrichment)}</span>}
            </div>
          )}

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Clock size={15} />
            <span>First seen: {formatTime(incident.first_seen)}</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Clock size={15} />
            <span>Last observed: {formatTime(incident.last_seen)} ({formatTimeAgo(incident.last_seen)})</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <ShieldAlert size={15} />
            <span>Alerts in chain: <strong style={{ color: 'var(--text-primary)' }}>{incident.alert_count}</strong></span>
          </div>
        </div>
      </div>

      {/* Grid: AI Briefing + Containment Actions */}
      <div className="detail-grid">
        <AiBriefing incidentId={incident.id} />

        <div className="card">
          <h2 className="card-title">
            <div className="card-title-left">
              <ShieldCheck size={18} className="card-title-icon" />
              <span>Analyst Containment & Notes</span>
            </div>
          </h2>

          {/* Simulated IP Block Button */}
          {incident.source_ip && (
            <div style={{ marginBottom: 18 }}>
              <button
                type="button"
                className={`btn ${ipBlocked ? 'btn-success' : 'btn-primary'}`}
                style={{ width: '100%', justifyContent: 'center', padding: '10px' }}
                onClick={handleSimulateBlock}
                disabled={ipBlocked || busy}
              >
                {ipBlocked ? <CheckCircle2 size={16} /> : <ShieldBan size={16} />}
                <span>{ipBlocked ? 'Firewall Rule Active (Simulated Block)' : `Simulate Perimeter Block for ${incident.source_ip}`}</span>
              </button>
            </div>
          )}

          <label className="field-label" htmlFor="assignee">Assigned Analyst</label>
          <div className="btn-row" style={{ marginBottom: 16 }}>
            <input 
              id="assignee" 
              className="form-control" 
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)} 
              placeholder="e.g. sec_analyst_01" 
              style={{ flex: 1 }}
            />
            <button type="button" className="btn" disabled={busy} onClick={() => save({ assignee })}>
              Save Assignee
            </button>
          </div>

          <label className="field-label" htmlFor="notes">Investigation Log & Findings</label>
          <textarea 
            id="notes" 
            className="form-control textarea" 
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Record forensic observations, hashes, host quarantine status, or root cause..." 
          />
          <div style={{ marginTop: 10, display: 'flex', justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => save({ notes })}>
              Save Findings
            </button>
          </div>
        </div>
      </div>

      {/* Timeline of Correlated Alerts */}
      <div className="card" style={{ marginBottom: 24 }}>
        <h2 className="card-title">
          <div className="card-title-left">
            <Clock size={18} className="card-title-icon" />
            <span>Correlated Detection Sequence ({incident.alerts?.length || 0})</span>
          </div>
        </h2>

        <ul className="timeline">
          {(incident.alerts || []).map((a) => (
            <li key={a.id} className={`sev-${a.severity}`}>
              <div className="timeline-header">
                <span className="timeline-time">{formatTime(a.timestamp)}</span>
                <span className="timeline-source">{sourceLabel(a.source)}</span>
                <SeverityBadge severity={a.severity} />
                <span className="muted" style={{ fontSize: 12 }}>({formatTimeAgo(a.timestamp)})</span>
              </div>
              <div className="timeline-reason">
                <div style={{ fontWeight: 600, marginBottom: 4 }}>{a.reason}</div>
                {a.details && Object.keys(a.details).length > 0 && (
                  <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 6 }}>
                    {JSON.stringify(a.details)}
                  </div>
                )}
              </div>
            </li>
          ))}
        </ul>
      </div>

      {/* Correlated Raw Log Lines */}
      <div className="card">
        <div className="card-title">
          <div className="card-title-left">
            <Terminal size={18} className="card-title-icon" />
            <span>Underlying Evidence Logs ({(incident.logs || []).length})</span>
          </div>
          <input
            type="text"
            className="form-control"
            style={{ width: 220, fontSize: 12, padding: '6px 12px' }}
            placeholder="Filter evidence logs..."
            value={logSearch}
            onChange={(e) => setLogSearch(e.target.value)}
          />
        </div>

        {filteredLogs.length === 0 ? (
          <p className="empty-note">No raw log lines found matching query in this incident's correlation window.</p>
        ) : (
          <div className="data-table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>User</th>
                  <th>Host</th>
                  <th>Outcome</th>
                  <th>Raw Event Telemetry</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatTime(l.timestamp)}
                    </td>
                    <td className="mono" style={{ color: 'var(--accent-cyan)' }}>{l.source_ip}</td>
                    <td>{l.username || '—'}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{l.host || '—'}</td>
                    <td>
                      {l.outcome ? (
                        <span 
                          className="badge" 
                          style={{ 
                            background: l.outcome === 'success' ? 'rgba(16, 185, 129, 0.15)' : 'rgba(255, 0, 85, 0.15)',
                            color: l.outcome === 'success' ? 'var(--accent-emerald)' : 'var(--severity-critical)',
                            borderColor: l.outcome === 'success' ? 'rgba(16, 185, 129, 0.3)' : 'rgba(255, 0, 85, 0.3)'
                          }}
                        >
                          {l.outcome}
                        </span>
                      ) : '—'}
                    </td>
                    <td className="mono" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{l.raw_message}</td>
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