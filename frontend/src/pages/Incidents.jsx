import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api';
import { ActionButtons, SeverityBadge, StatusPill, MitreTag, CopyButton } from '../components/Shared';
import { describeGeo, formatTime, formatTimeAgo, severityRank, exportToCSV } from '../components/helpers';
import { 
  Search, 
  Download, 
  ExternalLink, 
  X, 
  Globe, 
  ShieldAlert, 
  Clock 
} from 'lucide-react';
import '../incidents.css';

const TABS = [
  { key: 'active', label: 'Active', test: (i) => i.status !== 'resolved' },
  { key: 'critical', label: 'Critical Only', test: (i) => i.status !== 'resolved' && i.severity === 'critical' },
  { key: 'resolved', label: 'Resolved', test: (i) => i.status === 'resolved' },
  { key: 'all', label: 'All Incidents', test: () => true },
];

export default function Incidents({ incidents = [], onChange }) {
  const [tab, setTab] = useState('active');
  const [search, setSearch] = useState('');
  const [busyId, setBusyId] = useState(null);
  const [inspectIncident, setInspectIncident] = useState(null);

  const currentTab = TABS.find((t) => t.key === tab) || TABS[0];

  // Filter by tab + search query
  const filtered = incidents.filter((inc) => {
    if (!currentTab.test(inc)) return false;
    if (!search) return true;
    const q = search.toLowerCase();
    const title = (inc.title || '').toLowerCase();
    const summary = (inc.summary || '').toLowerCase();
    const ip = (inc.source_ip || '').toLowerCase();
    const assignee = (inc.assignee || '').toLowerCase();
    return title.includes(q) || summary.includes(q) || ip.includes(q) || assignee.includes(q);
  });

  // Sort: open first, then worst severity, then freshest
  const rows = [...filtered].sort((a, b) =>
    (a.status === 'open' ? 0 : 1) - (b.status === 'open' ? 0 : 1) ||
    severityRank(b.severity) - severityRank(a.severity) ||
    new Date(b.last_seen) - new Date(a.last_seen)
  );

  const act = async (id, status) => {
    setBusyId(id);
    try {
      await api.patch(`/incidents/${id}`, { status });
      await onChange();
      if (inspectIncident?.id === id) {
        setInspectIncident(prev => prev ? { ...prev, status } : null);
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleExport = () => {
    exportToCSV('soc_incidents_export', rows, {
      id: 'Incident ID',
      title: 'Title',
      severity: 'Severity',
      status: 'Status',
      source_ip: 'Attacker IP',
      alert_count: 'Alert Count',
      first_seen: 'First Seen',
      last_seen: 'Last Seen',
      assignee: 'Assignee',
    });
  };

  return (
    <div className="page-content animation-fade-in">
      <div className="dashboard-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 className="dashboard-title" style={{ fontSize: 28 }}>Security Incidents Hub</h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 4 }}>
            Correlated attack chains grouped by adversary IP and targeted user identities.
          </p>
        </div>
        <div className="btn-row">
          <button type="button" className="btn" onClick={handleExport}>
            <Download size={14} />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Tabs & Search Filter Bar */}
      <div className="tabs-container">
        <div className="tabs">
          {TABS.map((t) => {
            const count = incidents.filter(t.test).length;
            return (
              <button
                key={t.key}
                type="button"
                className={`tab ${tab === t.key ? 'active' : ''}`}
                onClick={() => setTab(t.key)}
              >
                <span>{t.label}</span>
                <span className="tab-badge">{count}</span>
              </button>
            );
          })}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ position: 'relative' }}>
            <Search size={14} style={{ position: 'absolute', left: 12, top: 12, color: 'var(--text-muted)' }} />
            <input
              type="text"
              className="form-control"
              style={{ paddingLeft: 34, width: 280 }}
              placeholder="Search by IP, title, assignee..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>
      </div>

      {/* Incidents List */}
      {rows.length === 0 ? (
        <div className="card">
          <p className="empty-note">
            {tab === 'active' 
              ? 'Zero active incidents! All telemetry streams nominal.' 
              : 'No incidents match current filter parameters.'}
          </p>
        </div>
      ) : (
        <div className="incident-list">
          {rows.map((inc) => (
            <div key={inc.id} className={`incident-card ${inc.severity}`}>
              <div className="incident-head">
                <SeverityBadge severity={inc.severity} />
                <StatusPill status={inc.status} />
                <MitreTag text={inc.title} eventType={inc.summary} />
                <Link to={`/incidents/${inc.id}`} className="incident-title" style={{ textDecoration: 'none' }}>
                  {inc.title}
                </Link>
                <button
                  type="button"
                  className="btn"
                  style={{ fontSize: 12, padding: '4px 10px' }}
                  onClick={() => setInspectIncident(inc)}
                  title="Quick inspect drawer"
                >
                  <span>Quick Inspect</span>
                </button>
              </div>

              <p className="incident-summary">{inc.summary}</p>

              <div className="incident-meta">
                <span className="meta-chip">
                  <ShieldAlert size={14} />
                  <strong>{inc.alert_count}</strong> alert{inc.alert_count === 1 ? '' : 's'}
                </span>

                {inc.source_ip && (
                  <span className="meta-chip">
                    <Globe size={14} />
                    <span className="mono" style={{ color: 'var(--accent-cyan)' }}>{inc.source_ip}</span>
                    <CopyButton text={inc.source_ip} label="" />
                    {describeGeo(inc.enrichment) && (
                      <span className="muted" style={{ fontSize: 12 }}>· {describeGeo(inc.enrichment)}</span>
                    )}
                  </span>
                )}

                <span className="meta-chip">
                  <Clock size={14} />
                  <span>Last: {formatTimeAgo(inc.last_seen)}</span>
                </span>

                {inc.assignee && (
                  <span className="meta-chip" style={{ color: 'var(--accent-purple)' }}>
                    Assigned: {inc.assignee}
                  </span>
                )}

                <span className="spacer"></span>

                <ActionButtons 
                  status={inc.status} 
                  busy={busyId === inc.id} 
                  onAction={(s) => act(inc.id, s)} 
                />

                <Link to={`/incidents/${inc.id}`} className="btn btn-primary" style={{ padding: '6px 12px' }}>
                  <span>Full Investigation</span>
                  <ExternalLink size={12} />
                </Link>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Slideout Quick Inspect Drawer */}
      {inspectIncident && (
        <div className="quick-drawer-overlay" onClick={() => setInspectIncident(null)}>
          <div className="quick-drawer-panel" onClick={(e) => e.stopPropagation()}>
            <button 
              type="button" 
              className="drawer-close-btn" 
              onClick={() => setInspectIncident(null)}
              title="Close Drawer"
            >
              <X size={18} />
            </button>

            <div>
              <div style={{ display: 'flex', gap: 10, marginBottom: 12 }}>
                <SeverityBadge severity={inspectIncident.severity} />
                <StatusPill status={inspectIncident.status} />
              </div>
              <h2 style={{ fontSize: 22, color: 'var(--text-primary)', marginBottom: 8 }}>
                {inspectIncident.title}
              </h2>
              <p style={{ color: 'var(--text-secondary)', fontSize: 14 }}>
                {inspectIncident.summary}
              </p>
            </div>

            <div className="card" style={{ padding: 18 }}>
              <div className="card-title" style={{ fontSize: 14, marginBottom: 12 }}>Adversary Attribution</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
                <div><strong>Source IP:</strong> <span className="mono" style={{ color: 'var(--accent-cyan)' }}>{inspectIncident.source_ip || 'Distributed Vector'}</span></div>
                {inspectIncident.enrichment && (
                  <div><strong>Intelligence:</strong> {describeGeo(inspectIncident.enrichment)}</div>
                )}
                <div><strong>First Observed:</strong> {formatTime(inspectIncident.first_seen)}</div>
                <div><strong>Latest Activity:</strong> {formatTime(inspectIncident.last_seen)}</div>
              </div>
            </div>

            <div>
              <h3 style={{ fontSize: 15, marginBottom: 12, color: 'var(--text-primary)' }}>Quick Response Action</h3>
              <ActionButtons 
                status={inspectIncident.status} 
                busy={busyId === inspectIncident.id} 
                onAction={(s) => act(inspectIncident.id, s)} 
              />
            </div>

            <div style={{ marginTop: 'auto', paddingTop: 20 }}>
              <Link 
                to={`/incidents/${inspectIncident.id}`} 
                className="btn btn-primary" 
                style={{ width: '100%', justifyContent: 'center', padding: 12 }}
              >
                <span>Open Full Incident Investigation War-Room</span>
                <ExternalLink size={14} />
              </Link>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
