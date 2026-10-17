import { Radio, ArrowRight } from 'lucide-react';
import { Link } from 'react-router-dom';
import { formatTimeAgo } from './helpers';

export default function ThreatTicker({ anomalies = [] }) {
  // Grab the 5 most urgent alerts
  const urgent = anomalies
    .filter(a => a.severity === 'critical' || a.severity === 'high')
    .slice(0, 8);

  if (urgent.length === 0) return null;

  return (
    <div className="threat-ticker-container">
      <div className="ticker-label">
        <Radio size={14} className="ticker-pulse-icon" />
        <span>LIVE TELEMETRY</span>
      </div>
      <div className="ticker-track-wrapper">
        <div className="ticker-track">
          {urgent.concat(urgent).map((item, idx) => (
            <div key={`${item.id}-${idx}`} className={`ticker-item sev-${item.severity}`}>
              <span className="ticker-dot"></span>
              <span className="ticker-ip mono">{item.source_ip}</span>
              <span className="ticker-reason">{item.reason}</span>
              <span className="ticker-time">{formatTimeAgo(item.timestamp)}</span>
              {item.incident_id && (
                <Link to={`/incidents/${item.incident_id}`} className="ticker-link">
                  INC#{item.incident_id} <ArrowRight size={10} />
                </Link>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
