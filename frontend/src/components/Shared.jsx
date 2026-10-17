import React, { useState } from 'react';
import { 
  Check, 
  Copy, 
  CheckCircle2, 
  Clock, 
  AlertTriangle, 
  Activity
} from 'lucide-react';
import { inferMitreTag } from './helpers';

export function SeverityBadge({ severity }) {
  const s = (severity || 'medium').toLowerCase();
  return (
    <span className={`badge badge-${s}`}>
      <span className="badge-glow-dot"></span>
      {s}
    </span>
  );
}

export function StatusPill({ status }) {
  const s = (status || 'open').toLowerCase();
  return (
    <span className={`status-pill status-${s}`}>
      {s === 'resolved' && <CheckCircle2 size={12} />}
      {s === 'acknowledged' && <Clock size={12} />}
      {s === 'open' && <AlertTriangle size={12} />}
      {s}
    </span>
  );
}

export function MitreTag({ text, eventType }) {
  const tag = inferMitreTag(text, eventType);
  return (
    <span className="mitre-tag" title={`${tag.category}: ${tag.name}`}>
      <span className="mitre-id">{tag.id}</span>
      <span className="mitre-name">{tag.name}</span>
    </span>
  );
}

export function CopyButton({ text, label = 'Copy' }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e) => {
    e.preventDefault();
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <button 
      type="button" 
      className={`btn-copy ${copied ? 'copied' : ''}`} 
      onClick={handleCopy} 
      title={`Copy "${text}" to clipboard`}
    >
      {copied ? <Check size={12} className="copy-icon" /> : <Copy size={12} className="copy-icon" />}
      {copied ? 'Copied!' : label}
    </button>
  );
}

export function ActionButtons({ status, onAction, busy }) {
  const act = (e, next) => {
    e.preventDefault();
    e.stopPropagation();
    onAction(next);
  };

  return (
    <div className="btn-row">
      {status === 'open' && (
        <button 
          type="button" 
          className="btn btn-primary" 
          disabled={busy} 
          onClick={(e) => act(e, 'acknowledged')}
        >
          <Clock size={14} />
          <span>Acknowledge</span>
        </button>
      )}
      {status !== 'resolved' && (
        <button 
          type="button" 
          className="btn btn-success" 
          disabled={busy} 
          onClick={(e) => act(e, 'resolved')}
        >
          <CheckCircle2 size={14} />
          <span>Resolve</span>
        </button>
      )}
      {status !== 'open' && (
        <button 
          type="button" 
          className="btn btn-reopen" 
          disabled={busy} 
          onClick={(e) => act(e, 'open')}
        >
          <Activity size={14} />
          <span>Reopen</span>
        </button>
      )}
    </div>
  );
}
