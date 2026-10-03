// Small React pieces used by several pages, so the look stays consistent.
// (Plain helper functions live in helpers.js.)

export function SeverityBadge({ severity }) {
  const s = severity || 'medium';
  return <span className={`badge badge-${s}`}>{s}</span>;
}

export function StatusPill({ status }) {
  const s = status || 'open';
  return <span className={`status-pill status-${s}`}>{s}</span>;
}

// The buttons that fit the current status: open -> Acknowledge/Resolve, etc.
// `onAction(newStatus)` does the work; `busy` greys the buttons while saving.
export function ActionButtons({ status, onAction, busy }) {
  const act = (e, next) => {
    e.preventDefault();      // so a click inside a clickable card does not also open the card
    e.stopPropagation();
    onAction(next);
  };
  return (
    <div className="btn-row">
      {status === 'open' && (
        <button type="button" className="btn btn-primary" disabled={busy} onClick={(e) => act(e, 'acknowledged')}>
          Acknowledge
        </button>
      )}
      {status !== 'resolved' && (
        <button type="button" className="btn btn-success" disabled={busy} onClick={(e) => act(e, 'resolved')}>
          Resolve
        </button>
      )}
      {status !== 'open' && (
        <button type="button" className="btn" disabled={busy} onClick={(e) => act(e, 'open')}>
          Reopen
        </button>
      )}
    </div>
  );
}
