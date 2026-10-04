import { useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api';
import { ActionButtons, SeverityBadge, StatusPill } from '../components/Shared';
import { describeGeo, formatTime, severityRank } from '../components/helpers';
import '../incidents.css';

const TABS = [
  { key: 'active', label: 'Active', test: (i) => i.status !== 'resolved' },
  { key: 'resolved', label: 'Resolved', test: (i) => i.status === 'resolved' },
  { key: 'all', label: 'All', test: () => true },
];

export default function Incidents({ incidents, onChange }) {
  const [tab, setTab] = useState('active');
  const [busyId, setBusyId] = useState(null);

  const current = TABS.find((t) => t.key === tab);
  // Open ones first, then the worst severity, then the most recent.
  const rows = incidents
    .filter(current.test)
    .sort((a, b) =>
      (a.status === 'open' ? 0 : 1) - (b.status === 'open' ? 0 : 1) ||
      severityRank(b.severity) - severityRank(a.severity) ||
      new Date(b.last_seen) - new Date(a.last_seen));

  const act = async (id, status) => {
    setBusyId(id);
    try {
      await api.patch(`/incidents/${id}`, { status });
      await onChange();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="page-content animation-fade-in">
      <div className="dashboard-header">
        <h1 className="dashboard-title">Incidents</h1>
      </div>

      <div className="tabs">
        {TABS.map((t) => (
          <button key={t.key} type="button" className={`tab ${tab === t.key ? 'active' : ''}`} onClick={() => setTab(t.key)}>
            {t.label} ({incidents.filter(t.test).length})
          </button>
        ))}
      </div>

      {rows.length === 0 ? (
        <div className="card">
          <p className="empty-note">
            {tab === 'active' ? 'No active incidents. Nothing needs your attention right now.' : 'Nothing here yet.'}
          </p>
        </div>
      ) : (
        <div className="incident-list">
          {rows.map((i) => (
            <Link key={i.id} to={`/incidents/${i.id}`} className="card incident-card">
              <div className="incident-head">
                <SeverityBadge severity={i.severity} />
                <StatusPill status={i.status} />
                <span className="incident-title">{i.title}</span>
              </div>
              <p className="incident-summary">{i.summary}</p>
              <div className="incident-meta">
                <span>{i.alert_count} alert{i.alert_count === 1 ? '' : 's'}</span>
                {i.source_ip && (
                  <span><span className="mono">{i.source_ip}</span>{describeGeo(i.enrichment) && ` · ${describeGeo(i.enrichment)}`}</span>
                )}
                <span>First seen {formatTime(i.first_seen)}</span>
                <span>Last seen {formatTime(i.last_seen)}</span>
                {i.assignee && <span>Assigned to {i.assignee}</span>}
                <span className="spacer"></span>
                <ActionButtons status={i.status} busy={busyId === i.id} onAction={(s) => act(i.id, s)} />
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
