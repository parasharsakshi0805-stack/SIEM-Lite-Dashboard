import { useEffect, useState } from 'react';
import api from '../api';

export default function AiBriefing({ incidentId }) {
  const [enabled, setEnabled] = useState(false);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api.get('/ai/status')
      .then((res) => setEnabled(Boolean(res.data.enabled)))
      .catch(() => setEnabled(false));
  }, []);

  // Opening a different incident clears the old answer.
  useEffect(() => {
    setResult(null);
    setError('');
  }, [incidentId]);

  const generate = () => {
    setBusy(true);
    setError('');
    api.post(`/incidents/${incidentId}/ai-summary`)
      .then((res) => setResult(res.data))
      .catch((err) => setError(err.response?.data?.detail || 'AI request failed.'))
      .finally(() => setBusy(false));
  };

  if (!enabled) return null;

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">AI briefing</h2>
      <button type="button" className="btn" onClick={generate} disabled={busy}>
        {busy ? 'Thinking...' : result ? 'Regenerate' : 'Explain this incident'}
      </button>
      {error && <p style={{ color: '#FF3366' }}>{error}</p>}
      {result && (
        <>
          <p style={{ whiteSpace: 'pre-wrap', marginTop: 12 }}>{result.summary}</p>
          {result.unverified_numbers?.length > 0 && (
            <p style={{ color: '#F5A623' }}>
              Warning: these numbers were not in the incident facts:{' '}
              {result.unverified_numbers.join(', ')}
            </p>
          )}
          <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
            {result.sources?.length > 0
              ? `Based on playbooks: ${result.sources.join(', ')}`
              : 'No matching playbook found, so this is general guidance only.'}
          </p>
        </>
      )}
    </div>
  );
}