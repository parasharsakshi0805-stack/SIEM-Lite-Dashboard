import React, { useState, useEffect, useRef, useCallback } from 'react';
import api from '../api';
import { SeverityBadge, CopyButton } from '../components/Shared';
import { formatTime, exportToCSV, exportToJSON } from '../components/helpers';
import { 
  Terminal, 
  Search, 
  Download, 
  ChevronLeft, 
  ChevronRight, 
  Play, 
  Pause,
  AlertTriangle 
} from 'lucide-react';

const QUICK_FILTERS = [
  { label: 'All Logs', severity: '', eventType: '', search: '' },
  { label: 'Failed Logins', severity: '', eventType: 'login_attempt', search: 'failure' },
  { label: 'Port Scans', severity: '', eventType: 'port_scan', search: '' },
  { label: 'Malware Alerts', severity: '', eventType: 'malware_alert', search: '' },
  { label: 'Critical Only', severity: 'critical', eventType: '', search: '' },
];

export default function Logs() {
  const [logs, setLogs] = useState([]);
  const [severity, setSeverity] = useState('');
  const [eventType, setEventType] = useState('');
  const [search, setSearch] = useState('');
  const [skip, setSkip] = useState(0);
  const [limit, setLimit] = useState(50);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [isLiveStream, setIsLiveStream] = useState(false);
  const tableEndRef = useRef(null);

  useEffect(() => {
    setSkip(0);
  }, [severity, eventType, search]);

  const fetchLogs = useCallback(() => {
    setLoading(true);
    const params = { limit, skip };
    if (severity) params.severity = severity;
    if (eventType) params.event_type = eventType;

    api.get('/logs', { params })
      .then((res) => {
        setLogs(res.data || []);
        setError(null);
      })
      .catch((err) => {
        console.error("Failed to fetch logs:", err);
        setError('Failed to fetch system logs. Check backend connectivity.');
      })
      .finally(() => setLoading(false));
  }, [limit, skip, severity, eventType]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  // Live Stream Polling Simulation
  useEffect(() => {
    if (!isLiveStream) return undefined;
    const interval = setInterval(() => {
      fetchLogs();
    }, 4000);
    return () => clearInterval(interval);
  }, [isLiveStream, fetchLogs]);

  const filteredLogs = logs.filter((log) => {
    if (!search) return true;
    const q = search.toLowerCase();
    const rawMsg = (log.raw_message || '').toLowerCase();
    const srcIp = (log.source_ip || '').toLowerCase();
    const user = (log.username || '').toLowerCase();
    const host = (log.host || '').toLowerCase();
    return rawMsg.includes(q) || srcIp.includes(q) || user.includes(q) || host.includes(q);
  });

  const handleExportCSV = () => {
    exportToCSV('system_telemetry_logs', filteredLogs, {
      id: 'ID',
      timestamp: 'Timestamp',
      source_ip: 'Source IP',
      event_type: 'Event Type',
      severity: 'Severity',
      username: 'User',
      host: 'Host',
      outcome: 'Outcome',
      raw_message: 'Message',
    });
  };

  const handleExportJSON = () => {
    exportToJSON('system_telemetry_logs', filteredLogs);
  };

  return (
    <div className="page-content animation-fade-in">
      {/* Header */}
      <div className="dashboard-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 className="dashboard-title" style={{ fontSize: 28, display: 'flex', alignItems: 'center', gap: 10 }}>
            <Terminal size={26} className="card-title-icon" />
            System Telemetry & Raw Event Stream
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 4 }}>
            Direct ingestion pipeline explorer with real-time audit tracing and attribute filters.
          </p>
        </div>
        <div className="btn-row">
          <button 
            type="button" 
            className={`btn ${isLiveStream ? 'btn-primary' : ''}`}
            onClick={() => setIsLiveStream(prev => !prev)}
            title="Toggle live periodic stream polling"
          >
            {isLiveStream ? <Pause size={14} /> : <Play size={14} />}
            <span>{isLiveStream ? 'Streaming Active' : 'Live Stream'}</span>
          </button>
          <button type="button" className="btn" onClick={handleExportCSV}>
            <Download size={14} />
            <span>CSV</span>
          </button>
          <button type="button" className="btn" onClick={handleExportJSON}>
            <Download size={14} />
            <span>JSON</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="error-banner" style={{ marginBottom: 20 }}>
          <AlertTriangle size={18} className="error-icon" />
          <span>{error}</span>
        </div>
      )}

      {/* Quick Filter Chips */}
      <div style={{ display: 'flex', gap: 8, marginBottom: 16, overflowX: 'auto', paddingBottom: 4 }}>
        {QUICK_FILTERS.map((qf, i) => {
          const isSelected = severity === qf.severity && eventType === qf.eventType && search === qf.search;
          return (
            <button
              key={i}
              type="button"
              className={`btn ${isSelected ? 'btn-primary' : ''}`}
              style={{ fontSize: 12, padding: '6px 12px', whiteSpace: 'nowrap' }}
              onClick={() => {
                setSeverity(qf.severity);
                setEventType(qf.eventType);
                setSearch(qf.search);
              }}
            >
              {qf.label}
            </button>
          );
        })}
      </div>

      {/* Search & Select Bars */}
      <div className="card">
        <div className="filters-bar">
          <select 
            className="form-control" 
            value={severity} 
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>

          <select 
            className="form-control" 
            value={eventType} 
            onChange={(e) => setEventType(e.target.value)}
          >
            <option value="">All Event Types</option>
            <option value="login_attempt">Login Attempt</option>
            <option value="file_access">File Access</option>
            <option value="port_scan">Port Scan</option>
            <option value="malware_alert">Malware Alert</option>
            <option value="config_change">Config Change</option>
          </select>

          <div style={{ position: 'relative', flex: 1, minWidth: 260 }}>
            <Search size={14} style={{ position: 'absolute', left: 12, top: 12, color: 'var(--text-muted)' }} />
            <input
              type="text"
              className="form-control"
              style={{ paddingLeft: 34, width: '100%' }}
              placeholder="Filter message, IP, user, host..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        {/* Terminal Styled Table */}
        <div className="data-table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Event Type</th>
                <th>Severity</th>
                <th>Identity</th>
                <th>Outcome</th>
                <th>Payload Message</th>
              </tr>
            </thead>
            <tbody>
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: 40, color: 'var(--text-secondary)' }}>
                    {loading ? 'Streaming logs...' : 'No telemetry records matching filter parameters.'}
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatTime(log.timestamp)}
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="mono" style={{ color: 'var(--accent-cyan)' }}>{log.source_ip}</span>
                        <CopyButton text={log.source_ip} label="" />
                      </div>
                    </td>
                    <td>
                      <span className="mono" style={{ fontSize: 12, color: 'var(--text-primary)' }}>
                        {(log.event_type || '').replace('_', ' ')}
                      </span>
                    </td>
                    <td>
                      <SeverityBadge severity={log.severity} />
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {log.username ? <span style={{ color: 'var(--accent-purple)' }}>{log.username}</span> : '—'}
                    </td>
                    <td>
                      {log.outcome ? (
                        <span 
                          className="badge" 
                          style={{ 
                            background: log.outcome === 'success' ? 'rgba(16, 185, 129, 0.15)' : 'rgba(255, 0, 85, 0.15)',
                            color: log.outcome === 'success' ? 'var(--accent-emerald)' : 'var(--severity-critical)',
                            borderColor: log.outcome === 'success' ? 'rgba(16, 185, 129, 0.3)' : 'rgba(255, 0, 85, 0.3)'
                          }}
                        >
                          {log.outcome}
                        </span>
                      ) : '—'}
                    </td>
                    <td className="mono" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                      {log.raw_message}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <div ref={tableEndRef} />
        </div>

        {/* Pagination Bar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '16px 8px', flexWrap: 'wrap', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Showing records {skip + 1} - {skip + logs.length}
            </span>
            <select
              className="filter-select"
              style={{ padding: '4px 8px', fontSize: 12 }}
              value={limit}
              onChange={(e) => {
                setLimit(Number(e.target.value));
                setSkip(0);
              }}
            >
              <option value={25}>25 / page</option>
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>
          <div className="btn-row">
            <button 
              type="button" 
              className="btn" 
              disabled={skip === 0 || loading} 
              onClick={() => setSkip(Math.max(0, skip - limit))}
            >
              <ChevronLeft size={14} />
              <span>Previous</span>
            </button>
            <button 
              type="button" 
              className="btn" 
              disabled={logs.length < limit || loading} 
              onClick={() => setSkip(skip + limit)}
            >
              <span>Next</span>
              <ChevronRight size={14} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
