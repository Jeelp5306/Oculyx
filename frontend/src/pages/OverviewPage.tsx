import { EventsChart } from '../components/EventsChart';
import { SeverityBadge, SeverityIcon } from '../components/SeverityBadge';
import { AlertStatusBadge, EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { NavSection, Severity, StatsResponse, TimeRangeKey } from '../types';
import { formatNumber, SEVERITY_LABEL, SEVERITY_ORDER } from '../utils/format';

export function OverviewPage({
  stats,
  loading,
  error,
  timeRange,
  onRetry,
  onSelectSeverity,
  onSelectDevice,
  onOpenAlert,
  onNavigate,
}: {
  stats: StatsResponse | null;
  loading: boolean;
  error: string | null;
  timeRange: TimeRangeKey;
  onRetry: () => void;
  onSelectSeverity: (severity: Severity) => void;
  onSelectDevice: (deviceId: string) => void;
  onOpenAlert: (alertId: string) => void;
  onNavigate: (section: NavSection) => void;
}) {
  if (loading && !stats) {
    return (
      <div className="stack-lg">
        <div className="sev-cards-grid">
          {SEVERITY_ORDER.map((s) => (
            <div key={s} className="panel skeleton-card" />
          ))}
        </div>
        <div className="panel">
          <SkeletonRows rows={6} />
        </div>
      </div>
    );
  }

  if (error && !stats) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  if (!stats) return null;

  const totalEvents = SEVERITY_ORDER.reduce((sum, s) => sum + (stats.severity_counts[s] || 0), 0);
  const osEntries = Object.entries(stats.device_health.by_os);

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Security Overview</h1>
          <p className="muted">Most urgent alerts and event activity over the last {timeRange}.</p>
        </div>
      </div>

      <section className="sev-cards-grid" aria-label="Events by severity">
        {SEVERITY_ORDER.map((sev) => (
          <button
            key={sev}
            type="button"
            className={`sev-card sev-card-${sev}`}
            onClick={() => onSelectSeverity(sev)}
          >
            <div className="sev-card-top">
              <span className={`sev-card-label sev-${sev}`}>
                <SeverityIcon severity={sev} size={16} />
                <span>{SEVERITY_LABEL[sev]}</span>
              </span>
              <span className="muted small-meta">Open logs →</span>
            </div>
            <div className="sev-card-count">{formatNumber(stats.severity_counts[sev] || 0)}</div>
          </button>
        ))}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Events Over Time (Stacked by Severity)</h2>
          <span className="muted">{formatNumber(totalEvents)} total events</span>
        </div>
        <EventsChart buckets={stats.events_over_time} range={timeRange} />
      </section>

      <div className="grid-2">
        <section className="panel">
          <div className="panel-head">
            <h2>Top Devices at Risk</h2>
            <button type="button" className="link-btn" onClick={() => onNavigate('devices')}>
              View all devices
            </button>
          </div>
          {stats.top_devices.length === 0 ? (
            <EmptyState
              title="No active device risk data"
              description="Enrol a Linux or Windows device to begin collecting telemetry."
              action={
                <button type="button" className="btn btn-primary btn-sm" onClick={() => onNavigate('devices')}>
                  Go to Devices
                </button>
              }
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>OS</th>
                    <th>Open Alerts</th>
                    <th>Crit / High</th>
                    <th>Events</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.top_devices.map((d) => (
                    <tr key={d.device_id}>
                      <td>
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => onSelectDevice(d.device_id)}
                        >
                          {d.hostname}
                        </button>
                        <div className="muted mono small-meta">{d.device_id}</div>
                      </td>
                      <td>{d.os}</td>
                      <td>{d.open_alerts}</td>
                      <td>
                        <span className="sev-text-critical">{d.critical}</span> /{' '}
                        <span className="sev-text-high">{d.high}</span>
                      </td>
                      <td>{formatNumber(d.total_events)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>Device Health by OS</h2>
          </div>
          <div className="health-summary-row">
            {(['Online', 'Delayed', 'Offline', 'Revoked'] as const).map((st) => (
              <div key={st} className="health-stat">
                <span className="muted">{st}</span>
                <strong>{stats.device_health.by_status[st] ?? 0}</strong>
              </div>
            ))}
          </div>
          {osEntries.length === 0 ? (
            <EmptyState
              title="No devices enrolled"
              description="Create a one-time enrolment token under Devices to onboard your first endpoint."
              action={
                <button type="button" className="btn btn-primary btn-sm" onClick={() => onNavigate('devices')}>
                  Add Device
                </button>
              }
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>OS</th>
                    <th>Total</th>
                    <th>Online</th>
                    <th>Delayed</th>
                    <th>Offline</th>
                    <th>Revoked</th>
                  </tr>
                </thead>
                <tbody>
                  {osEntries.map(([osName, counts]) => (
                    <tr key={osName}>
                      <td className="mono">{osName}</td>
                      <td>{counts.total}</td>
                      <td>{counts.Online}</td>
                      <td>{counts.Delayed}</td>
                      <td>{counts.Offline}</td>
                      <td>{counts.Revoked}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Latest Open Critical &amp; High Alerts</h2>
          <button type="button" className="link-btn" onClick={() => onNavigate('alerts')}>
            View all alerts
          </button>
        </div>
        {stats.latest_alerts.length === 0 ? (
          <EmptyState
            title="No open Critical or High alerts"
            description="Detection rules R001–R008 and custom rules are actively monitoring incoming events."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Alert</th>
                  <th>Device</th>
                  <th>User</th>
                  <th>Count</th>
                  <th>Last Seen</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {stats.latest_alerts.map((a) => (
                  <tr key={a.alert_id} className="clickable-row" onClick={() => onOpenAlert(a.alert_id)}>
                    <td>
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="link-btn text-left"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenAlert(a.alert_id);
                        }}
                      >
                        {a.rule_title}
                      </button>
                      <div className="muted mono small-meta">
                        {a.rule_id} {a.attack_ids.join(', ')}
                      </div>
                    </td>
                    <td>
                      {a.device_hostname} <span className="muted">({a.device_os})</span>
                    </td>
                    <td className="mono">{a.user || '—'}</td>
                    <td>{a.count}</td>
                    <td>
                      <Timestamp value={a.last_seen} />
                    </td>
                    <td>
                      <AlertStatusBadge status={a.status} />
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
