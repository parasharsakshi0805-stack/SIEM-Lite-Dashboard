// Plain helper functions and cybersecurity utilities

export const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
export const severityRank = (s) => SEVERITY_RANK[s?.toLowerCase()] ?? 0;

// Which detector produced an alert, in plain words with friendly icons/labels
const SOURCE_LABELS = {
  'rule:compromise': 'Compromise Rule',
  'rule:spray': 'Password Spray',
  'rule:distributed': 'Distributed Attack',
  'rule:slow_burn': 'Low & Slow Rule',
  'rule:critical_event': 'Critical Event Rule',
  sliding_window: 'Burst Detector',
  ml: 'Isolation Forest ML',
};
export const sourceLabel = (src) => SOURCE_LABELS[src] || src;

export const formatTime = (ts) => {
  if (!ts) return '—';
  const d = new Date(ts);
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
};

export const formatTimeAgo = (ts) => {
  if (!ts) return '';
  const seconds = Math.floor((new Date() - new Date(ts)) / 1000);
  if (seconds < 60) return `${Math.max(1, seconds)}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
};

// "Germany · AS24940 Hetzner Online GmbH" from IP enrichment
export const describeGeo = (geo) => {
  if (!geo) return '';
  if (geo.scope === 'private') return 'Private Network';
  const parts = [];
  if (geo.country) parts.push(geo.country);
  if (geo.asn) parts.push(`AS${geo.asn}${geo.org ? ` ${geo.org}` : ''}`);
  return parts.join(' · ');
};

// MITRE ATT&CK Classification inference
export const inferMitreTag = (text = '', eventType = '') => {
  const t = (text + ' ' + eventType).toLowerCase();
  if (t.includes('spray') || t.includes('brute') || t.includes('password') || t.includes('login')) {
    return { id: 'T1110', name: 'Brute Force / Spray', category: 'Credential Access' };
  }
  if (t.includes('port_scan') || t.includes('scan') || t.includes('probe')) {
    return { id: 'T1046', name: 'Network Service Discovery', category: 'Discovery' };
  }
  if (t.includes('compromise') || t.includes('logged in') || t.includes('success after fail')) {
    return { id: 'T1078', name: 'Valid Accounts Abuse', category: 'Initial Access' };
  }
  if (t.includes('malware') || t.includes('beacon') || t.includes('trojan')) {
    return { id: 'T1059', name: 'Command & Scripting', category: 'Execution' };
  }
  if (t.includes('config_change') || t.includes('permission')) {
    return { id: 'T1548', name: 'Privilege Escalation', category: 'Privilege Escalation' };
  }
  return { id: 'T1190', name: 'Exploit Public-Facing App', category: 'Initial Access' };
};

// Calculate SOC Threat Level (Defcon style)
export const calculateThreatLevel = (criticalEvents = 0, openIncidents = 0) => {
  if (criticalEvents > 200 || openIncidents > 20) {
    return { level: 'DEFCON 1 // CRITICAL', color: '#ff0055', bg: 'rgba(255, 0, 85, 0.15)', desc: 'Imminent threat posture. Multiple critical attack vectors active.' };
  }
  if (criticalEvents > 50 || openIncidents > 10) {
    return { level: 'DEFCON 2 // SEVERE', color: '#f97316', bg: 'rgba(249, 115, 22, 0.15)', desc: 'High alert status. Active intrusion attempts detected.' };
  }
  if (criticalEvents > 0 || openIncidents > 0) {
    return { level: 'DEFCON 3 // ELEVATED', color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.15)', desc: 'Elevated monitoring. Anomalies and open incidents tracked.' };
  }
  return { level: 'DEFCON 5 // NORMAL', color: '#10b981', bg: 'rgba(16, 185, 129, 0.15)', desc: 'All telemetry nominal. Perimeter secure.' };
};

// Export to CSV client-side
export const exportToCSV = (filename, rows, headers) => {
  if (!rows || !rows.length) return;
  const headerKeys = Object.keys(headers);
  const headerLabels = Object.values(headers);
  
  const csvContent = [
    headerLabels.join(','),
    ...rows.map(row => 
      headerKeys.map(key => {
        let val = row[key];
        if (val === null || val === undefined) val = '';
        if (typeof val === 'object') val = JSON.stringify(val);
        val = String(val).replace(/"/g, '""');
        return `"${val}"`;
      }).join(',')
    )
  ].join('\r\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', `${filename}_${Date.now()}.csv`);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
};

// Export to JSON client-side
export const exportToJSON = (filename, data) => {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', `${filename}_${Date.now()}.json`);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
};
