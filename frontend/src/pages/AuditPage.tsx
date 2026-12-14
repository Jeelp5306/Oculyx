import { useCallback, useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { AuditEntry, UserRole } from '../types';
import { canViewAudit } from '../utils/format';

export function AuditPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [items, setItems] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const allowed = canViewAudit(userRole);

  const loadAudit = useCallback(async () => {
    if (!allowed) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAuditLogs(200);
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load audit trail.');
    } finally {
      setLoading(false);
    }
  }, [allowed]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit, refreshTick]);

  if (!allowed) {
    return (
      <EmptyState
        title="Audit Trail Restricted"
        description="Only Admin and Auditor roles can view the append-only audit trail."
      />
    );
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Audit Trail</h1>
          <p className="muted">Append-only record of logins, alert triage, device enrolment/revocation, and rule changes.</p>
        </div>
      </div>

      <section className="panel">
        {loading && items.length === 0 ? (
          <SkeletonRows rows={6} />
        ) : error ? (
          <ErrorState message={error} onRetry={loadAudit} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No audit entries yet"
            description="Authentication events and administrative changes will appear here."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="mono">{entry.id}</td>
                    <td>
                      <Timestamp value={entry.timestamp} />
                    </td>
                    <td className="mono">{entry.actor}</td>
                    <td className="mono">{entry.action}</td>
                    <td className="mono">{entry.target || '—'}</td>
                    <td>
                      <code className="muted">{JSON.stringify(entry.details)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
