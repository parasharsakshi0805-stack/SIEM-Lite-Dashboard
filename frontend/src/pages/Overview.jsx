import React, { useState } from 'react';
import { 
  BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, 
  PieChart, Pie, Cell, Sector, AreaChart, Area, CartesianGrid 
} from 'recharts';
import { 
  Database, 
  AlertOctagon, 
  ShieldAlert, 
  Flame, 
  Globe, 
  Activity, 
  ArrowUpRight, 
  Download, 
  Radio, 
  ExternalLink,
  ChevronRight,
  TrendingUp,
  Cpu
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { SeverityBadge, StatusPill, CopyButton } from '../components/Shared';
import { calculateThreatLevel, exportToJSON, formatTimeAgo } from '../components/helpers';

const SEVERITY_COLORS = {
  low: '#00f0ff',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#ff0055',
};

const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];
const sortBySeverity = (rows = []) =>
  [...rows].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity?.toLowerCase()) - SEVERITY_ORDER.indexOf(b.severity?.toLowerCase()));

const renderActiveShape = (props) => {
  const { cx, cy, innerRadius, outerRadius, startAngle, endAngle, fill, payload, percent, value } = props;
  return (
    <g>
      <text x={cx} y={cy - 8} textAnchor="middle" fill="var(--text-primary)" fontSize={24} fontWeight={800} fontFamily="var(--font-display)">
        {value}
      </text>
      <text x={cx} y={cy + 16} textAnchor="middle" fill="var(--text-secondary)" fontSize={12} fontFamily="var(--font-mono)">
        {payload.severity?.toUpperCase()} ({(percent * 100).toFixed(0)}%)
      </text>
      <Sector 
        cx={cx} 
        cy={cy} 
        innerRadius={innerRadius} 
        outerRadius={outerRadius + 8} 
        startAngle={startAngle} 
        endAngle={endAngle} 
        fill={fill} 
        filter="drop-shadow(0 0 8px currentColor)"
      />
      <Sector 
        cx={cx} 
        cy={cy} 
        startAngle={startAngle} 
        endAngle={endAngle} 
        innerRadius={outerRadius + 12} 
        outerRadius={outerRadius + 15} 
        fill={fill} 
      />
    </g>
  );
};

export default function Overview({ stats, timeline, anomalies: _anomalies = [], incidents = [], onRefresh: _onRefresh }) {
  const [activePieIndex, setActivePieIndex] = useState(0);

  if (!stats) {
    return (
      <div className="loading-container">
        <div className="soc-loader">
          <div className="radar-spinner"></div>
          <Activity size={32} className="loader-center-icon" />
        </div>
        <p className="loading-text">LOADING TELEMETRY OVERVIEW...</p>
      </div>
    );
  }

  const summary = stats.summary || {};
  const threat = calculateThreatLevel(summary.critical_count, summary.open_incidents);

  const timelineData = (timeline || []).map((point) => ({
    ...point,
    label: new Date(point.hour).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
  }));

  // Top 5 urgent incidents for fast SOC action
  const urgentIncidents = [...incidents]
    .filter(i => i.status !== 'resolved')
    .slice(0, 5);

  const handleExportMetrics = () => {
    exportToJSON('siem_telemetry_snapshot', {
      timestamp: new Date().toISOString(),
      summary,
      stats,
      threat_level: threat.level,
    });
  };

  return (
    <div className="page-content animation-fade-in">
      {/* Overview Top Command Strip */}
      <div className="dashboard-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 className="dashboard-title" style={{ fontSize: 28, display: 'flex', alignItems: 'center', gap: 10 }}>
            <Activity className="card-title-icon" size={26} />
            SOC Telemetry Command Center
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 4 }}>
            Continuous real-time threat detection, anomaly clustering, and attack vector attribution.
          </p>
        </div>
        <div className="btn-row">
          <button type="button" className="btn btn-primary" onClick={handleExportMetrics}>
            <Download size={14} />
            <span>Export Snapshot</span>
          </button>
          <Link to="/incidents" className="btn">
            <span>Investigate Incidents</span>
            <ArrowUpRight size={14} />
          </Link>
        </div>
      </div>

      {/* Dynamic Threat Posture Banner */}
      <div 
        className="card" 
        style={{ 
          marginBottom: 24, 
          padding: '18px 24px', 
          borderColor: `${threat.color}55`, 
          background: `linear-gradient(90deg, ${threat.bg} 0%, rgba(13, 18, 30, 0.6) 100%)` 
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div 
              style={{ 
                width: 44, 
                height: 44, 
                borderRadius: 12, 
                display: 'flex', 
                alignItems: 'center', 
                justifyContent: 'center', 
                background: threat.color, 
                boxShadow: `0 0 20px ${threat.color}` 
              }}
            >
              <Radio size={22} color="#05050a" />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span className="mono" style={{ fontSize: 15, fontWeight: 800, color: threat.color, letterSpacing: '0.08em' }}>
                  {threat.level}
                </span>
                <span className="badge" style={{ background: 'rgba(255,255,255,0.08)', color: 'var(--text-primary)' }}>
                  ACTIVE DEFENSE POSTURE
                </span>
              </div>
              <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 4 }}>
                {threat.desc}
              </p>
            </div>
          </div>
          <div className="btn-row">
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              {summary.open_incidents} INCIDENTS REQUIRING TRIAGE
            </span>
          </div>
        </div>
      </div>

      {/* Dynamic Stat Cards */}
      <div className="stat-cards-grid">
        {/* Total Logs */}
        <div className="stat-card stat-card-cyan">
          <div className="stat-header">
            <span className="stat-label">Total Logs Ingested</span>
            <div className="stat-icon-wrapper">
              <Database size={18} />
            </div>
          </div>
          <div className="stat-body">
            <span className="stat-value">{summary.total_logs?.toLocaleString() ?? 0}</span>
            <span className="stat-trend">
              <TrendingUp size={12} color="var(--accent-cyan)" />
              LIVE FEED
            </span>
          </div>
        </div>

        {/* Open Incidents */}
        <div className="stat-card stat-card-critical">
          <div className="stat-header">
            <span className="stat-label">Open Incidents</span>
            <div className="stat-icon-wrapper">
              <AlertOctagon size={18} />
            </div>
          </div>
          <div className="stat-body">
            <span className="stat-value">{summary.open_incidents ?? 0}</span>
            <span className="stat-trend" style={{ color: 'var(--severity-critical)', background: 'rgba(255, 0, 85, 0.1)' }}>
              TRIAGE REQUIRED
            </span>
          </div>
        </div>

        {/* Open Anomalies */}
        <div className="stat-card stat-card-warning">
          <div className="stat-header">
            <span className="stat-label">Correlated Alerts</span>
            <div className="stat-icon-wrapper">
              <ShieldAlert size={18} />
            </div>
          </div>
          <div className="stat-body">
            <span className="stat-value">{summary.open_anomalies ?? 0}</span>
            <span className="stat-trend">
              {summary.total_anomalies ?? 0} TOTAL
            </span>
          </div>
        </div>

        {/* Critical Events */}
        <div className="stat-card stat-card-critical">
          <div className="stat-header">
            <span className="stat-label">Critical Severity</span>
            <div className="stat-icon-wrapper">
              <Flame size={18} />
            </div>
          </div>
          <div className="stat-body">
            <span className="stat-value">{summary.critical_count ?? 0}</span>
            <span className="stat-trend" style={{ color: 'var(--severity-critical)' }}>
              IMMEDIATE
            </span>
          </div>
        </div>

        {/* Unique Source IPs */}
        <div className="stat-card stat-card-purple">
          <div className="stat-header">
            <span className="stat-label">Unique Source IPs</span>
            <div className="stat-icon-wrapper">
              <Globe size={18} />
            </div>
          </div>
          <div className="stat-body">
            <span className="stat-value">{summary.unique_ips?.toLocaleString() ?? 0}</span>
            <span className="stat-trend">
              GLOBAL TRAFFIC
            </span>
          </div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="charts-grid" style={{ marginBottom: 24 }}>
        {/* Severity Breakdown Pie Chart */}
        <div className="card">
          <div className="card-title">
            <div className="card-title-left">
              <ShieldAlert size={18} className="card-title-icon" />
              <span>Severity Breakdown</span>
            </div>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>DISTRIBUTION</span>
          </div>
          <ResponsiveContainer width="100%" height={320}>
            <PieChart aria-label="Severity Breakdown">
              <defs>
                <filter id="glow" x="-20%" y="-20%" width="140%" height="140%">
                  <feGaussianBlur stdDeviation="3" result="blur" />
                  <feComposite in="SourceGraphic" in2="blur" operator="over" />
                </filter>
              </defs>
              <Pie
                data={sortBySeverity(stats.severity_breakdown)}
                dataKey="count"
                nameKey="severity"
                cx="50%"
                cy="50%"
                innerRadius={68}
                outerRadius={96}
                activeIndex={activePieIndex}
                activeShape={renderActiveShape}
                onMouseEnter={(_, index) => setActivePieIndex(index)}
                paddingAngle={4}
              >
                {sortBySeverity(stats.severity_breakdown).map((entry) => (
                  <Cell 
                    key={entry.severity} 
                    fill={SEVERITY_COLORS[entry.severity?.toLowerCase()] || 'var(--text-secondary)'} 
                    style={{ cursor: 'pointer', outline: 'none' }} 
                  />
                ))}
              </Pie>
              <Legend wrapperStyle={{ color: 'var(--text-secondary)', fontSize: 12, fontFamily: 'var(--font-mono)' }} />
              <Tooltip 
                content={({ active, payload }) => {
                  if (active && payload && payload.length) {
                    const data = payload[0];
                    return (
                      <div className="soc-chart-tooltip">
                        <div className="soc-chart-tooltip-title">{data.name} Severity</div>
                        <div className="soc-chart-tooltip-val">{data.value} Events</div>
                      </div>
                    );
                  }
                  return null;
                }} 
              />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Event Type Breakdown Bar Chart */}
        <div className="card">
          <div className="card-title">
            <div className="card-title-left">
              <Cpu size={18} className="card-title-icon" />
              <span>Event Classification</span>
            </div>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>ATTACK VECTORS</span>
          </div>
          <ResponsiveContainer width="100%" height={320}>
            <BarChart data={stats.event_type_breakdown} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
              <defs>
                <linearGradient id="barGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#00f0ff" stopOpacity={0.9} />
                  <stop offset="100%" stopColor="#3b82f6" stopOpacity={0.4} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255, 255, 255, 0.05)" vertical={false} />
              <XAxis 
                dataKey="event_type" 
                stroke="var(--text-muted)" 
                tick={{ fill: 'var(--text-secondary)', fontSize: 11, fontFamily: 'var(--font-mono)' }}
                tickFormatter={(val) => val.replace('_', ' ')}
              />
              <YAxis 
                stroke="var(--text-muted)" 
                tick={{ fill: 'var(--text-secondary)', fontSize: 11, fontFamily: 'var(--font-mono)' }} 
                allowDecimals={false} 
              />
              <Tooltip 
                cursor={{ fill: 'rgba(0, 240, 255, 0.06)' }}
                content={({ active, payload }) => {
                  if (active && payload && payload.length) {
                    const data = payload[0];
                    return (
                      <div className="soc-chart-tooltip">
                        <div className="soc-chart-tooltip-title">{(data.payload.event_type || '').replace('_', ' ')}</div>
                        <div className="soc-chart-tooltip-val">{data.value} Occurrences</div>
                      </div>
                    );
                  }
                  return null;
                }} 
              />
              <Bar dataKey="count" fill="url(#barGradient)" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Bottom Row: Top Source IPs & 24h Timeline */}
      <div className="charts-grid" style={{ marginBottom: 24 }}>
        {/* Top Attacking Source IPs */}
        <div className="card">
          <div className="card-title">
            <div className="card-title-left">
              <Globe size={18} className="card-title-icon" />
              <span>Top Source Threat IPs</span>
            </div>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>TOP 5 SOURCES</span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={stats.top_source_ips} layout="vertical" margin={{ top: 5, right: 20, left: 20, bottom: 5 }}>
              <defs>
                <linearGradient id="ipBarGradient" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#f59e0b" stopOpacity={0.6} />
                  <stop offset="100%" stopColor="#f97316" stopOpacity={1} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255, 255, 255, 0.05)" horizontal={false} />
              <XAxis type="number" stroke="var(--text-muted)" tick={{ fill: 'var(--text-secondary)', fontSize: 11, fontFamily: 'var(--font-mono)' }} allowDecimals={false} />
              <YAxis 
                type="category" 
                dataKey="ip" 
                stroke="var(--text-muted)" 
                tick={{ fill: 'var(--accent-cyan)', fontSize: 12, fontFamily: 'var(--font-mono)' }} 
                width={120} 
              />
              <Tooltip 
                cursor={{ fill: 'rgba(245, 158, 11, 0.08)' }} 
                content={({ active, payload }) => {
                  if (active && payload && payload.length) {
                    const data = payload[0];
                    return (
                      <div className="soc-chart-tooltip">
                        <div className="soc-chart-tooltip-title mono">{data.payload.ip}</div>
                        <div className="soc-chart-tooltip-val" style={{ color: 'var(--severity-medium)' }}>{data.value} Detected Events</div>
                      </div>
                    );
                  }
                  return null;
                }}
              />
              <Bar dataKey="count" fill="url(#ipBarGradient)" radius={[0, 6, 6, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Log Volume Timeline */}
        <div className="card">
          <div className="card-title">
            <div className="card-title-left">
              <Activity size={18} className="card-title-icon" />
              <span>Telemetry Ingestion Volume (24h)</span>
            </div>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>HOURLY RATE</span>
          </div>
          <ResponsiveContainer width="100%" height={280}>
            <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
              <defs>
                <linearGradient id="volumeArea" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#00f0ff" stopOpacity={0.45} />
                  <stop offset="90%" stopColor="#00f0ff" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255, 255, 255, 0.05)" />
              <XAxis dataKey="label" stroke="var(--text-muted)" tick={{ fill: 'var(--text-secondary)', fontSize: 11, fontFamily: 'var(--font-mono)' }} />
              <YAxis stroke="var(--text-muted)" tick={{ fill: 'var(--text-secondary)', fontSize: 11, fontFamily: 'var(--font-mono)' }} allowDecimals={false} />
              <Tooltip 
                content={({ active, payload }) => {
                  if (active && payload && payload.length) {
                    const data = payload[0];
                    return (
                      <div className="soc-chart-tooltip">
                        <div className="soc-chart-tooltip-title">{data.payload.label}</div>
                        <div className="soc-chart-tooltip-val">{data.value} Ingested Logs</div>
                      </div>
                    );
                  }
                  return null;
                }}
              />
              <Area type="monotone" dataKey="count" stroke="#00f0ff" strokeWidth={2} fillOpacity={1} fill="url(#volumeArea)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Urgent Incidents Live Triage Section */}
      <div className="card">
        <div className="card-title">
          <div className="card-title-left">
            <AlertOctagon size={18} className="card-title-icon" />
            <span>High Priority Open Incidents Requiring Analyst Triage</span>
          </div>
          <Link to="/incidents" className="btn btn-primary" style={{ fontSize: 12 }}>
            <span>View All ({incidents.length})</span>
            <ChevronRight size={14} />
          </Link>
        </div>

        {urgentIncidents.length === 0 ? (
          <p className="empty-note">All incidents currently resolved. Monitoring live telemetry streams.</p>
        ) : (
          <div className="data-table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Source IP</th>
                  <th>Alerts</th>
                  <th>First / Last Seen</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {urgentIncidents.map((inc) => (
                  <tr key={inc.id}>
                    <td><SeverityBadge severity={inc.severity} /></td>
                    <td>
                      <Link to={`/incidents/${inc.id}`} style={{ color: 'inherit', textDecoration: 'none', fontWeight: 600 }}>
                        {inc.title}
                      </Link>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className="mono" style={{ color: 'var(--accent-cyan)' }}>{inc.source_ip || 'Distributed'}</span>
                        {inc.source_ip && <CopyButton text={inc.source_ip} label="" />}
                      </div>
                    </td>
                    <td className="mono">{inc.alert_count}</td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {formatTimeAgo(inc.last_seen)}
                    </td>
                    <td><StatusPill status={inc.status} /></td>
                    <td>
                      <Link to={`/incidents/${inc.id}`} className="btn btn-primary" style={{ padding: '4px 10px', fontSize: 12 }}>
                        <span>Inspect</span>
                        <ExternalLink size={12} />
                      </Link>
                    </td>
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