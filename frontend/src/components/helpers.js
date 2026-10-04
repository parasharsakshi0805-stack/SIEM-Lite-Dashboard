// Plain helper functions shared by several pages (kept separate from the
// React components so the linter's "fast refresh" rule stays happy).

export const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
export const severityRank = (s) => SEVERITY_RANK[s] ?? 0;

// Which detector produced an alert, in plain words.
const SOURCE_LABELS = {
  'rule:compromise': 'Compromise rule',
  'rule:spray': 'Spray rule',
  'rule:distributed': 'Distributed rule',
  'rule:slow_burn': 'Slow-burn rule',
  'rule:critical_event': 'Critical-event rule',
  sliding_window: 'Burst detector',
  ml: 'ML model',
};
export const sourceLabel = (src) => SOURCE_LABELS[src] || src;

export const formatTime = (ts) => (ts ? new Date(ts).toLocaleString() : '—');

// "Germany · AS24940 Hetzner Online GmbH" from the enrichment the backend attaches to an IP.
// Returns '' when there is nothing to show (enrichment is optional and may be switched off).
export const describeGeo = (geo) => {
  if (!geo) return '';
  if (geo.scope === 'private') return 'private network';
  const parts = [];
  if (geo.country) parts.push(geo.country);
  if (geo.asn) parts.push(`AS${geo.asn}${geo.org ? ` ${geo.org}` : ''}`);
  return parts.join(' · ');
};

