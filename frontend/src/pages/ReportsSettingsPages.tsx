import { useState } from 'react';
import { api, ApiError } from '../api/client';
import type { AuthUser, TimeRangeKey } from '../types';
import { computeTimeRange } from '../utils/format';

export function ReportsPage({ timeRange }: { timeRange: TimeRangeKey }) {
  const [exporting, setExporting] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  async function handleExportAlertsJson() {
    setExporting(true);
    setStatusMsg(null);
    try {
      const [alertsRes, statsRes] = await Promise.all([
        api.getAlerts(),
        (() => {
          const { from, to } = computeTimeRange(timeRange);
          return api.getStats(from, to);
        })(),
      ]);
      const payload = JSON.stringify({ exported_at: new Date().toISOString(), stats: statsRes, alerts: alertsRes.items }, null, 2);
      const blob = new Blob([payload], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `siem-report-${timeRange}.json`;
      link.click();
      URL.revokeObjectURL(url);
      setStatusMsg(`Exported ${alertsRes.items.length} alerts for the ${timeRange} summary.`);
    } catch (err) {
      setStatusMsg(err instanceof ApiError ? err.message : 'Export failed.');
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Reports</h1>
          <p className="muted">v1 summary export for alerts and time-range event metrics.</p>
        </div>
      </div>

      <section className="panel stack-md">
        <h2>SOC Summary Export (v1)</h2>
        <p className="muted">
          Download a JSON snapshot of current alerts and severity statistics for the selected {timeRange} window.
        </p>
        <div className="row-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={exporting}
            onClick={handleExportAlertsJson}
          >
            {exporting ? 'Preparing export...' : `Export ${timeRange} Report (JSON)`}
          </button>
        </div>
        {statusMsg ? <p className="muted">{statusMsg}</p> : null}
      </section>
    </div>
  );
}

export function SettingsPage({ user }: { user: AuthUser }) {
  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Settings</h1>
          <p className="muted">Session security posture, role permissions, and v1 MVP scope.</p>
        </div>
      </div>

      <section className="panel stack-md">
        <h2>Current Session</h2>
        <dl className="kv-grid">
          <dt>Signed-in user</dt>
          <dd className="mono">{user.username}</dd>
          <dt>Assigned role</dt>
          <dd className="mono">{user.role}</dd>
          <dt>Session policy</dt>
          <dd>HttpOnly + SameSite=Strict cookie · 30m idle timeout · 8h max lifetime · CSRF header enforced</dd>
          <dt>UI safety policy</dt>
          <dd>Plain-text log rendering only · no HTML injection · no auto-linked URLs</dd>
        </dl>
      </section>

      <section className="panel stack-md">
        <h2>RBAC Permission Matrix</h2>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Action</th>
                <th>Admin</th>
                <th>Analyst</th>
                <th>Auditor</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>View events and alerts</td>
                <td>Yes</td>
                <td>Yes</td>
                <td>Yes</td>
              </tr>
              <tr>
                <td>Update alerts &amp; replay rules</td>
                <td>Yes</td>
                <td>Yes</td>
                <td>No</td>
              </tr>
              <tr>
                <td>Manage devices &amp; rules</td>
                <td>Yes</td>
                <td>No</td>
                <td>No</td>
              </tr>
              <tr>
                <td>View audit trail</td>
                <td>Yes</td>
                <td>No</td>
                <td>Yes</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
