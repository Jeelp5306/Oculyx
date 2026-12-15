import { useCallback, useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink } from '../components/EntityLink';
import { SeverityBadge, SeverityIcon } from '../components/SeverityBadge';
import { AlertStatusBadge, EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { AlertRecord, AlertStatus, Severity } from '../types';
import { SEVERITY_LABEL, SEVERITY_ORDER, triggerBlobDownload } from '../utils/format';
import { useListNavigation } from '../utils/useListNavigation';

export function AlertsPage({
  refreshTick,
  onOpenAlert,
  onCountsChange,
  shortcutsEnabled = true,
}: {
  refreshTick: number;
  onOpenAlert: (alertId: string) => void;
  onCountsChange: (openCount: number) => void;
  shortcutsEnabled?: boolean;
}) {
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [statusFilter, setStatusFilter] = useState<AlertStatus | ''>('');
  const [items, setItems] = useState<AlertRecord[]>([]);
  const [counts, setCounts] = useState<Record<Severity, number>>({
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getAlerts({
        severity: severityFilter,
        status: statusFilter,
      });
      setItems(data.items);
      setCounts(data.counts);
      const total = data.counts.critical + data.counts.high + data.counts.medium + data.counts.low;
      if (!severityFilter && !statusFilter) {
        onCountsChange(total);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load alerts.');
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, onCountsChange]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts, refreshTick]);

  const { activeIndex } = useListNavigation(
    items.length,
    (idx) => {
      const target = items[idx];
      if (target) onOpenAlert(target.alert_id);
    },
    shortcutsEnabled,
  );

  const totalAll = counts.critical + counts.high + counts.medium + counts.low;

  function exportAlertsCsv() {
    const header = ['alert_id', 'severity', 'title', 'device', 'os', 'user', 'count', 'first_seen', 'last_seen', 'status', 'assignee'];
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = items.map((a) =>
      [a.alert_id, a.severity, a.rule_title, a.device_hostname || a.device_id, a.device_os, a.user || '', a.count, a.first_seen, a.last_seen, a.status, a.assignee || '']
        .map(esc)
        .join(','),
    );
    const csv = [header.join(','), ...rows].join('\n');
    triggerBlobDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'oculyx-alerts.csv');
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <div className="badge-row">
            <h1>Alerts Triage</h1>
            <span className="tag-pill mono">{totalAll} total</span>
          </div>
          <p className="muted">Grouped security detections with MITRE ATT&amp;CK v19 context and triage workflow.</p>
        </div>

        <div className="row-actions wrap">
          <div className="field-inline">
            <label htmlFor="alerts-status-filter">Status</label>
            <select
              id="alerts-status-filter"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as AlertStatus | '')}
            >
              <option value="">All statuses</option>
              <option value="new">New</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="closed">Closed</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={exportAlertsCsv} disabled={items.length === 0}>
            Export CSV
          </button>
        </div>
      </div>

      <div className="sev-tabs" role="tablist" aria-label="Filter alerts by severity">
        <button
          type="button"
          role="tab"
          aria-selected={severityFilter === ''}
          className={`sev-tab ${severityFilter === '' ? 'sev-tab-active' : ''}`}
          onClick={() => setSeverityFilter('')}
        >
          <span>All</span>
          <span className="tab-count">{totalAll}</span>
        </button>
        {SEVERITY_ORDER.map((sev) => (
          <button
            key={sev}
            type="button"
            role="tab"
            aria-selected={severityFilter === sev}
            className={`sev-tab ${severityFilter === sev ? 'sev-tab-active' : ''}`}
            onClick={() => setSeverityFilter(sev)}
          >
            <span className={`sev-${sev} tab-sev-label`}>
              <SeverityIcon severity={sev} size={13} />
              <span>{SEVERITY_LABEL[sev]}</span>
            </span>
            <span className="tab-count">{counts[sev] ?? 0}</span>
          </button>
        ))}
      </div>

      <section className="panel">
        {loading && items.length === 0 ? (
          <SkeletonRows rows={6} />
        ) : error ? (
          <ErrorState message={error} onRetry={loadAlerts} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No matching alerts"
            description="Try clearing the severity or status filter, or wait for new detection matches."
            action={
              severityFilter || statusFilter ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    setSeverityFilter('');
                    setStatusFilter('');
                  }}
                >
                  Clear filters
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Device</th>
                  <th>OS</th>
                  <th>User</th>
                  <th>Count</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                  <th>Status</th>
                  <th>Assignee</th>
                </tr>
              </thead>
              <tbody>
                {items.map((a, idx) => (
                  <tr
                    key={a.alert_id}
                    className={`clickable-row ${idx === activeIndex ? 'row-selected' : ''}`}
                    tabIndex={0}
                    onClick={() => onOpenAlert(a.alert_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onOpenAlert(a.alert_id);
                      }
                    }}
                  >
                    <td>
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td>
                      <div className="cell-title">{a.rule_title}</div>
                      <div className="muted mono small-meta">
                        {a.rule_id} {a.attack_ids.join(', ')}
                      </div>
                    </td>
                    <td>
                      <EntityLink type="host" value={a.device_hostname || a.device_id} />
                    </td>
                    <td className="mono">{a.device_os}</td>
                    <td>
                      {a.user ? <EntityLink type="user" value={a.user} /> : <span className="muted">—</span>}
                    </td>
                    <td>{a.count}</td>
                    <td>
                      <Timestamp value={a.first_seen} />
                    </td>
                    <td>
                      <Timestamp value={a.last_seen} />
                    </td>
                    <td>
                      <AlertStatusBadge status={a.status} />
                    </td>
                    <td className="mono">{a.assignee || '—'}</td>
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
