import React, { useEffect, useState } from 'react';
import api from '../api';
import { 
  Sparkles, 
  BrainCircuit, 
  AlertTriangle, 
  Copy, 
  Check, 
  RefreshCw, 
  BookOpen 
} from 'lucide-react';

export default function AiBriefing({ incidentId }) {
  const [enabled, setEnabled] = useState(false);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    api.get('/ai/status')
      .then((res) => setEnabled(Boolean(res.data.enabled)))
      .catch(() => setEnabled(false));
  }, []);

  useEffect(() => {
    setResult(null);
    setError('');
  }, [incidentId]);

  const generate = () => {
    setBusy(true);
    setError('');
    api.post(`/incidents/${incidentId}/ai-summary`)
      .then((res) => setResult(res.data))
      .catch((err) => setError(err.response?.data?.detail || 'AI Co-pilot request failed.'))
      .finally(() => setBusy(false));
  };

  const handleCopy = () => {
    if (!result?.summary) return;
    navigator.clipboard.writeText(result.summary);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  if (!enabled) return null;

  return (
    <div 
      className="card" 
      style={{ 
        marginBottom: 24, 
        borderColor: 'rgba(168, 85, 247, 0.4)', 
        background: 'linear-gradient(135deg, rgba(20, 15, 35, 0.75) 0%, rgba(13, 18, 30, 0.85) 100%)',
        boxShadow: '0 8px 30px rgba(168, 85, 247, 0.15)' 
      }}
    >
      <div className="card-title">
        <div className="card-title-left">
          <BrainCircuit size={20} color="var(--accent-purple)" />
          <span style={{ background: 'linear-gradient(135deg, #ffffff, #c084fc)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>
            AI Security Co-Pilot Analysis
          </span>
          <span className="badge" style={{ background: 'rgba(168, 85, 247, 0.15)', color: 'var(--accent-purple)', borderColor: 'rgba(168, 85, 247, 0.3)' }}>
            LLM INVESTIGATOR
          </span>
        </div>
        {result && (
          <div className="btn-row">
            <button type="button" className="btn btn-copy" onClick={handleCopy}>
              {copied ? <Check size={12} /> : <Copy size={12} />}
              <span>{copied ? 'Copied' : 'Copy Briefing'}</span>
            </button>
            <button type="button" className="btn" onClick={generate} disabled={busy}>
              <RefreshCw size={12} className={busy ? 'spinning' : ''} />
              <span>Regenerate</span>
            </button>
          </div>
        )}
      </div>

      {!result && !busy && (
        <div>
          <p style={{ color: 'var(--text-secondary)', fontSize: 14, marginBottom: 16 }}>
            Execute automated playbook retrieval, attack chain correlation, and recommended containment steps using our on-premise AI model.
          </p>
          <button type="button" className="btn btn-primary" onClick={generate} style={{ padding: '10px 20px' }}>
            <Sparkles size={16} />
            <span>Generate Incident Briefing</span>
          </button>
        </div>
      )}

      {busy && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '24px 0', color: 'var(--accent-purple)' }}>
          <RefreshCw size={20} className="spinning" />
          <span className="mono" style={{ fontSize: 14, letterSpacing: '0.05em' }}>
            AI ANALYST CORRELATING ATTACK LOGS & PLAYBOOKS...
          </span>
        </div>
      )}

      {error && (
        <div className="error-banner" style={{ marginTop: 16 }}>
          <AlertTriangle size={18} className="error-icon" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div style={{ marginTop: 14 }}>
          <div 
            style={{ 
              background: 'rgba(0, 0, 0, 0.35)', 
              border: '1px solid rgba(255, 255, 255, 0.08)', 
              borderRadius: 10, 
              padding: '16px 20px', 
              fontSize: 14, 
              lineHeight: 1.7, 
              whiteSpace: 'pre-wrap', 
              color: 'var(--text-primary)' 
            }}
          >
            {result.summary}
          </div>

          {result.unverified_numbers?.length > 0 && (
            <div 
              style={{ 
                marginTop: 12, 
                display: 'flex', 
                alignItems: 'center', 
                gap: 8, 
                padding: '8px 14px', 
                background: 'rgba(245, 158, 11, 0.1)', 
                border: '1px solid rgba(245, 158, 11, 0.3)', 
                borderRadius: 8, 
                color: 'var(--severity-medium)', 
                fontSize: 12 
              }}
            >
              <AlertTriangle size={14} />
              <span>Telemetry check: Hallucination warning on unverified figures: {result.unverified_numbers.join(', ')}</span>
            </div>
          )}

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 14, fontSize: 12, color: 'var(--text-secondary)' }}>
            <BookOpen size={14} color="var(--accent-purple)" />
            <span>
              {result.sources?.length > 0
                ? `Mapped Playbook References: ${result.sources.join(', ')}`
                : 'General MITRE containment guidance applied.'}
            </span>
          </div>
        </div>
      )}
    </div>
  );
}