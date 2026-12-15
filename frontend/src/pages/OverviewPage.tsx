import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink, normalizeEntityType } from '../components/EntityLink';
import { EventsChart } from '../components/EventsChart';
import { SeverityBadge, SeverityIcon } from '../components/SeverityBadge';
import { AlertStatusBadge, EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  AlertRecord,
  CaseSummaryRecord,
  CertinSummary,
  DashboardLayoutRecord,
  DashboardLayoutWidget,
  DashboardWidgetId,
  DPDPSummary,
  HomePersona,
  IncidentRecord,
  NavSection,
  QueryDSL,
  SavedSearchRecord,
  Severity,
  StatsResponse,
  TimeRangeKey,
  UserRole,
} from '../types';
import {
  defaultPersonaForRole,
  formatDurationMinutes,
  formatNumber,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
} from '../utils/format';

const WIDGET_LABELS: Record<DashboardWidgetId, string> = {
  severity_cards: 'Events by Severity',
  events_chart: 'Events Over Time',
  incidents_queue: 'Open Incidents Queue',
  latest_alerts: 'Latest Critical & High Alerts',
  top_devices: 'Top Devices at Risk',
  device_health: 'Device Health by OS',
  manager_kpis: 'SOC Manager KPIs & SLA',
  analyst_workload: 'Workload per Analyst',
  noisy_rules: 'Top Noisy Rules',
  ciso_posture: 'Executive Risk & Compliance Posture',
  compliance_summary: 'India DPDP & CERT-In Summary',
  pinned_searches: 'Pinned Saved Searches',
};

const DEFAULT_PERSONA_WIDGETS: Record<HomePersona, DashboardWidgetId[]> = {
  analyst: [
    'severity_cards',
    'incidents_queue',
    'latest_alerts',
    'events_chart',
    'pinned_searches',
    'top_devices',
  ],
  manager: [
    'manager_kpis',
    'analyst_workload',
    'noisy_rules',
    'events_chart',
    'top_devices',
    'pinned_searches',
  ],
  ciso: [
    'ciso_posture',
    'compliance_summary',
    'incidents_queue',
    'device_health',
    'events_chart',
    'pinned_searches',
  ],
};

function defaultWidgetConfig(persona: HomePersona): DashboardLayoutWidget[] {
  return DEFAULT_PERSONA_WIDGETS[persona].map((id) => ({ id, visible: true }));
}

function mergeSavedWidgets(
  persona: HomePersona,
  records: DashboardLayoutRecord[],
): { record: DashboardLayoutRecord | null; widgets: DashboardLayoutWidget[] } {
  const layoutName = `home-${persona}`;
  const match = records.find((r) => r.name === layoutName) ?? null;
  const fallback = defaultWidgetConfig(persona);
  if (!match || Array.isArray(match.layout) || !Array.isArray(match.layout.widgets)) {
    return { record: match, widgets: fallback };
  }
  const validIds = new Set<DashboardWidgetId>(Object.keys(WIDGET_LABELS) as DashboardWidgetId[]);
  const seen = new Set<DashboardWidgetId>();
  const merged: DashboardLayoutWidget[] = [];
  for (const w of match.layout.widgets) {
    if (w && validIds.has(w.id) && !seen.has(w.id)) {
      seen.add(w.id);
      merged.push({ id: w.id, visible: Boolean(w.visible) });
    }
  }
  for (const d of fallback) {
    if (!seen.has(d.id)) {
      merged.push(d);
    }
  }
  return { record: match, widgets: merged };
}

export function OverviewPage({
  userRole,
  stats,
  loading,
  error,
  timeRange,
  refreshTick,
  onRetry,
  onSelectSeverity,
  onSelectDevice,
  onOpenAlert,
  onNavigate,
  onRunSavedDsl,
}: {
  userRole: UserRole;
  stats: StatsResponse | null;
  loading: boolean;
  error: string | null;
  timeRange: TimeRangeKey;
  refreshTick: number;
  onRetry: () => void;
  onSelectSeverity: (severity: Severity) => void;
  onSelectDevice: (deviceId: string) => void;
  onOpenAlert: (alertId: string) => void;
  onNavigate: (section: NavSection) => void;
  onRunSavedDsl?: (dsl: QueryDSL) => void;
}) {
  const [persona, setPersona] = useState<HomePersona>(() => defaultPersonaForRole(userRole));
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [allAlerts, setAllAlerts] = useState<AlertRecord[]>([]);
  const [cases, setCases] = useState<CaseSummaryRecord[]>([]);
  const [dpdp, setDpdp] = useState<DPDPSummary | null>(null);
  const [certin, setCertin] = useState<CertinSummary | null>(null);
  const [savedSearches, setSavedSearches] = useState<SavedSearchRecord[]>([]);
  const [pinnedCounts, setPinnedCounts] = useState<Record<string, number>>({});

  const [layouts, setLayouts] = useState<DashboardLayoutRecord[]>([]);
  const [widgets, setWidgets] = useState<DashboardLayoutWidget[]>(() =>
    defaultWidgetConfig(defaultPersonaForRole(userRole)),
  );
  const [activeLayoutId, setActiveLayoutId] = useState<string | undefined>(undefined);
  const [shareLayout, setShareLayout] = useState(false);
  const [customizing, setCustomizing] = useState(false);
  const [savingLayout, setSavingLayout] = useState(false);
  const [layoutMsg, setLayoutMsg] = useState<string | null>(null);

  const loadExtra = useCallback(async () => {
    const [incRes, alertsRes, casesRes, ssRes, layoutRes, dpdpRes, certinRes] =
      await Promise.allSettled([
        api.getIncidents({ limit: 50 }),
        api.getAlerts(),
        api.getCases(),
        api.getSavedSearches(),
        api.getLayouts(),
        api.getDpdpSummary(),
        api.getCertinSummary(),
      ]);

    if (incRes.status === 'fulfilled') setIncidents(incRes.value.items);
    if (alertsRes.status === 'fulfilled') setAllAlerts(alertsRes.value.items);
    if (casesRes.status === 'fulfilled') setCases(casesRes.value.items);
    if (ssRes.status === 'fulfilled') setSavedSearches(ssRes.value.items);
    if (layoutRes.status === 'fulfilled') setLayouts(layoutRes.value.items);
    if (dpdpRes.status === 'fulfilled') setDpdp(dpdpRes.value);
    if (certinRes.status === 'fulfilled') setCertin(certinRes.value);
  }, []);

  useEffect(() => {
    loadExtra();
  }, [loadExtra, refreshTick]);

  useEffect(() => {
    const { record, widgets: merged } = mergeSavedWidgets(persona, layouts);
    setWidgets(merged);
    setActiveLayoutId(record?.id);
    setShareLayout(Boolean(record?.shared));
  }, [persona, layouts]);

  const managerMetrics = useMemo(() => {
    const openAlerts = allAlerts.filter((a) => a.status === 'new' || a.status === 'acknowledged');
    const ackDurations: number[] = [];
    const resolveDurations: number[] = [];
    for (const al of allAlerts) {
      const startMs = new Date(al.first_seen).getTime();
      if (Number.isNaN(startMs)) continue;
      for (const h of al.history || []) {
        const hMs = new Date(h.timestamp).getTime();
        if (Number.isNaN(hMs) || hMs < startMs) continue;
        const mins = (hMs - startMs) / 60000;
        if (h.status === 'acknowledged') ackDurations.push(mins);
        if (h.status === 'closed' || h.status === 'false_positive') resolveDurations.push(mins);
      }
    }
    const mttd =
      ackDurations.length > 0
        ? formatDurationMinutes(ackDurations.reduce((a, b) => a + b, 0) / ackDurations.length)
        : '—';
    const mttr =
      resolveDurations.length > 0
        ? formatDurationMinutes(
            resolveDurations.reduce((a, b) => a + b, 0) / resolveDurations.length,
          )
        : '—';

    const breachedCases = cases.filter((c) => c.sla_breached).length;
    const openCases = cases.filter((c) => c.status !== 'resolved' && c.status !== 'closed').length;

    const workloadMap = new Map<string, { alerts: number; cases: number }>();
    for (const a of openAlerts) {
      const key = a.assignee || 'Unassigned';
      const cur = workloadMap.get(key) ?? { alerts: 0, cases: 0 };
      cur.alerts += 1;
      workloadMap.set(key, cur);
    }
    for (const c of cases.filter((x) => x.status !== 'resolved' && x.status !== 'closed')) {
      const key = c.assignee || 'Unassigned';
      const cur = workloadMap.get(key) ?? { alerts: 0, cases: 0 };
      cur.cases += 1;
      workloadMap.set(key, cur);
    }
    const workload = Array.from(workloadMap.entries())
      .map(([assignee, counts]) => ({ assignee, ...counts, total: counts.alerts + counts.cases }))
      .sort((a, b) => b.total - a.total);

    const ruleMap = new Map<
      string,
      { rule_id: string; rule_title: string; count: number; fp_count: number }
    >();
    for (const a of allAlerts) {
      const cur = ruleMap.get(a.rule_id) ?? {
        rule_id: a.rule_id,
        rule_title: a.rule_title,
        count: 0,
        fp_count: 0,
      };
      cur.count += a.count;
      if (a.status === 'false_positive') cur.fp_count += 1;
      ruleMap.set(a.rule_id, cur);
    }
    const noisyRules = Array.from(ruleMap.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);

    return {
      openAlertsCount: openAlerts.length,
      mttd,
      mttr,
      openCases,
      breachedCases,
      workload,
      noisyRules,
    };
  }, [allAlerts, cases]);

  const pinnedSearches = useMemo(
    () => savedSearches.filter((s) => s.pin_as_widget),
    [savedSearches],
  );

  async function handleRunPinned(ss: SavedSearchRecord) {
    try {
      const res = await api.dslSearch(ss.dsl);
      setPinnedCounts((prev) => ({ ...prev, [ss.id]: res.total }));
    } catch {
      // ignore
    }
  }

  function moveWidget(idx: number, dir: -1 | 1) {
    const nextIdx = idx + dir;
    if (nextIdx < 0 || nextIdx >= widgets.length) return;
    const copy = [...widgets];
    const [item] = copy.splice(idx, 1);
    copy.splice(nextIdx, 0, item);
    setWidgets(copy);
  }

  function toggleWidget(id: DashboardWidgetId) {
    setWidgets((prev) => prev.map((w) => (w.id === id ? { ...w, visible: !w.visible } : w)));
  }

  async function handleSaveLayout() {
    setSavingLayout(true);
    setLayoutMsg(null);
    try {
      const saved = await api.upsertLayout({
        id: activeLayoutId,
        name: `home-${persona}`,
        layout: { persona, widgets },
        shared: shareLayout,
      });
      setActiveLayoutId(saved.id);
      setLayoutMsg('Layout saved.');
      const refreshed = await api.getLayouts();
      setLayouts(refreshed.items);
    } catch (err) {
      setLayoutMsg(err instanceof ApiError ? err.message : 'Failed to save layout.');
    } finally {
      setSavingLayout(false);
    }
  }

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
  const openIncidents = incidents.filter((i) => i.status === 'open' || i.status === 'investigating');
  const critHighIncidents = openIncidents.filter(
    (i) => i.severity === 'critical' || i.severity === 'high',
  );

  function renderWidget(widgetId: DashboardWidgetId) {
    switch (widgetId) {
      case 'severity_cards':
        return (
          <section key={widgetId} className="sev-cards-grid" aria-label="Events by severity">
            {SEVERITY_ORDER.map((sev) => {
              const cur = stats!.severity_counts[sev] || 0;
              const prev = stats!.previous_severity_counts?.[sev];
              const delta = prev !== undefined ? cur - prev : null;
              const deltaText =
                delta === null
                  ? `Last ${timeRange}`
                  : delta > 0
                    ? `+${formatNumber(delta)} vs prev`
                    : delta < 0
                      ? `${formatNumber(delta)} vs prev`
                      : '0 vs prev';
              return (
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
                    <span className="muted small-meta">Logs →</span>
                  </div>
                  <div className="sev-card-bottom">
                    <div className="sev-card-count">{formatNumber(cur)}</div>
                    <span className="sev-card-delta">{deltaText}</span>
                  </div>
                </button>
              );
            })}
          </section>
        );

      case 'events_chart':
        return (
          <section key={widgetId} className="panel phone-hide">
            <div className="panel-head">
              <h2>Events Over Time (Stacked by Severity)</h2>
              <span className="muted time-tabular">{formatNumber(totalEvents)} total events</span>
            </div>
            <EventsChart buckets={stats!.events_over_time} range={timeRange} />
          </section>
        );

      case 'incidents_queue':
        return (
          <section key={widgetId} className="panel">
            <div className="panel-head">
              <h2>Open Incidents Queue ({openIncidents.length})</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('incidents')}>
                Open Incidents →
              </button>
            </div>
            {openIncidents.length === 0 ? (
              <EmptyState
                title="No open incidents"
                description="Correlated multi-alert attack chains will appear here automatically."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Incident</th>
                      <th>Alerts</th>
                      <th>Entities</th>
                      <th>Last Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {openIncidents.slice(0, 6).map((inc) => (
                      <tr key={inc.id} className="clickable-row" onClick={() => onNavigate('incidents')}>
                        <td>
                          <SeverityBadge severity={inc.severity} />
                        </td>
                        <td>
                          <div className="cell-title">{inc.title}</div>
                          <div className="muted mono small-meta">
                            {inc.id} · {inc.status}
                          </div>
                        </td>
                        <td>{inc.alert_count}</td>
                        <td>
                          <div className="badge-row">
                            {inc.entities.slice(0, 3).map((e, i) => (
                              <EntityLink
                                key={`${e.type}-${e.value}-${i}`}
                                type={normalizeEntityType(e.type)}
                                value={e.value}
                              />
                            ))}
                          </div>
                        </td>
                        <td>
                          <Timestamp value={inc.last_seen} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );

      case 'latest_alerts':
        return (
          <section key={widgetId} className="panel">
            <div className="panel-head">
              <h2>Latest Open Critical &amp; High Alerts</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('alerts')}>
                View all alerts
              </button>
            </div>
            {stats!.latest_alerts.length === 0 ? (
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
                    {stats!.latest_alerts.map((a) => (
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
                          <EntityLink type="host" value={a.device_hostname || a.device_id} />
                        </td>
                        <td>
                          {a.user ? <EntityLink type="user" value={a.user} /> : <span className="muted">—</span>}
                        </td>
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
        );

      case 'top_devices':
        return (
          <section key={widgetId} className="panel phone-hide">
            <div className="panel-head">
              <h2>Top Devices at Risk</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('devices')}>
                View all devices
              </button>
            </div>
            {stats!.top_devices.length === 0 ? (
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
                    {stats!.top_devices.map((d) => (
                      <tr key={d.device_id}>
                        <td>
                          <div className="badge-row">
                            <EntityLink type="host" value={d.hostname} />
                            <button
                              type="button"
                              className="link-btn small-meta"
                              onClick={() => onSelectDevice(d.device_id)}
                            >
                              logs
                            </button>
                          </div>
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
        );

      case 'device_health': {
        const osChartColors = [
          'var(--chart-terracotta)',
          'var(--chart-olive)',
          'var(--chart-cream)',
          'var(--chart-grey)',
        ];
        const totalOsDevices = osEntries.reduce((sum, [, c]) => sum + c.total, 0);
        return (
          <section key={widgetId} className="panel phone-hide">
            <div className="panel-head">
              <h2>Device Health by OS</h2>
            </div>
            {totalOsDevices > 0 ? (
              <>
                <div className="os-bar-track" role="img" aria-label="Devices by operating system">
                  {osEntries.map(([osName, counts], idx) => (
                    <div
                      key={osName}
                      className="os-bar-seg"
                      style={{
                        width: `${Math.max(4, (counts.total / totalOsDevices) * 100)}%`,
                        background: osChartColors[idx % osChartColors.length],
                      }}
                      title={`${osName}: ${counts.total}`}
                    />
                  ))}
                </div>
                <div className="chart-legend" style={{ marginBottom: 'var(--sp-3)' }}>
                  {osEntries.map(([osName, counts], idx) => (
                    <span key={osName} className="legend-item">
                      <span
                        className="legend-swatch"
                        style={{ background: osChartColors[idx % osChartColors.length] }}
                      />
                      <span className="mono">{osName}</span> ({counts.total})
                    </span>
                  ))}
                </div>
              </>
            ) : null}
            <div className="health-summary-row">
              {(['Online', 'Delayed', 'Offline', 'Revoked'] as const).map((st) => (
                <div key={st} className="health-stat">
                  <span className="muted">{st}</span>
                  <strong>{stats!.device_health.by_status[st] ?? 0}</strong>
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
        );
      }

      case 'manager_kpis':
        return (
          <section key={widgetId} className="sev-cards-grid phone-hide" aria-label="SOC Manager KPIs">
            <div className="panel stack-xs">
              <span className="muted small-meta">Mean Time to Acknowledge (MTTD)</span>
              <strong className="kpi-value">{managerMetrics.mttd}</strong>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">Mean Time to Resolve (MTTR)</span>
              <strong className="kpi-value">{managerMetrics.mttr}</strong>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">Open Cases / SLA Breaches</span>
              <strong className="kpi-value">
                {managerMetrics.openCases} /{' '}
                <span className={managerMetrics.breachedCases > 0 ? 'sev-text-critical' : ''}>
                  {managerMetrics.breachedCases}
                </span>
              </strong>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">Open Alerts / Open Incidents</span>
              <strong className="kpi-value">
                {managerMetrics.openAlertsCount} / {openIncidents.length}
              </strong>
            </div>
          </section>
        );

      case 'analyst_workload':
        return (
          <section key={widgetId} className="panel phone-hide">
            <div className="panel-head">
              <h2>Workload per Analyst</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('alerts')}>
                Assign alerts →
              </button>
            </div>
            {managerMetrics.workload.length === 0 ? (
              <EmptyState title="No active workload" description="No open alerts or cases assigned." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Assignee</th>
                      <th>Open Alerts</th>
                      <th>Open Cases</th>
                      <th>Total</th>
                    </tr>
                  </thead>
                  <tbody>
                    {managerMetrics.workload.map((row) => (
                      <tr key={row.assignee}>
                        <td className="mono">{row.assignee}</td>
                        <td>{row.alerts}</td>
                        <td>{row.cases}</td>
                        <td>
                          <strong>{row.total}</strong>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );

      case 'noisy_rules':
        return (
          <section key={widgetId} className="panel phone-hide">
            <div className="panel-head">
              <h2>Top Noisy Rules</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('rules')}>
                Tune rules →
              </button>
            </div>
            {managerMetrics.noisyRules.length === 0 ? (
              <EmptyState title="No rule triggers yet" description="Alert volume by rule will appear here." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Title</th>
                      <th>Triggered Events</th>
                      <th>False Positives</th>
                    </tr>
                  </thead>
                  <tbody>
                    {managerMetrics.noisyRules.map((r) => (
                      <tr key={r.rule_id}>
                        <td className="mono">{r.rule_id}</td>
                        <td>{r.rule_title}</td>
                        <td>{r.count}</td>
                        <td>{r.fp_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        );

      case 'ciso_posture':
        return (
          <section key={widgetId} className="sev-cards-grid phone-hide" aria-label="CISO Risk Posture">
            <div className="panel stack-xs">
              <span className="muted small-meta">Critical / High Open Incidents</span>
              <strong className="kpi-value">{critHighIncidents.length}</strong>
              <span className="muted small-meta">{openIncidents.length} total open incidents</span>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">DPDP Readiness Score</span>
              <strong className="kpi-value">{dpdp ? `${dpdp.readiness_score}%` : '—'}</strong>
              <span className="muted small-meta">
                {dpdp ? `${dpdp.readiness_status} · ${dpdp.gap_count} gap(s)` : 'Summary unavailable'}
              </span>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">CERT-In Log Completeness</span>
              <strong className="kpi-value">
                {certin ? `${certin.checklist.required_completeness_percent}%` : '—'}
              </strong>
              <span className="muted small-meta">
                {certin
                  ? `${certin.reporting_tracker.filter((t) => t.overdue).length} overdue 6h item(s)`
                  : 'Summary unavailable'}
              </span>
            </div>
            <div className="panel stack-xs">
              <span className="muted small-meta">Audit Log Tamper Proof</span>
              <strong className="kpi-value">
                {certin ? (certin.audit_proof.valid ? 'Verified' : 'Tampered') : '—'}
              </strong>
              <span className="muted small-meta">
                {certin ? `${certin.audit_proof.checked_entries} chained entries` : ''}
              </span>
            </div>
          </section>
        );

      case 'compliance_summary':
        return (
          <section key={widgetId} className="panel stack-md phone-hide">
            <div className="panel-head" style={{ marginBottom: 0 }}>
              <h2>India Compliance Overview (DPDP &amp; CERT-In)</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('compliance')}>
                View compliance →
              </button>
            </div>
            <div className="grid-2">
              <dl className="kv-grid">
                <dt>PII Assets</dt>
                <dd>{dpdp ? dpdp.inventory_summary.personal_data_assets : '—'}</dd>
                <dt>Unowned PII Assets</dt>
                <dd>{dpdp ? dpdp.inventory_summary.unowned_assets : '—'}</dd>
                <dt>Open DPDP Breaches</dt>
                <dd>{dpdp ? dpdp.breach_summary.open : '—'}</dd>
                <dt>Open Consent Requests</dt>
                <dd>{dpdp ? dpdp.consent_summary.open : '—'}</dd>
              </dl>
              <dl className="kv-grid">
                <dt>Retention Policy</dt>
                <dd>
                  {certin
                    ? `${certin.retention.retention_days}d (${certin.retention.compliant ? 'CERT-In 180d OK' : 'Below 180d'})`
                    : '—'}
                </dd>
                <dt>NTP Clock Sync</dt>
                <dd>{certin ? certin.ntp.status : '—'}</dd>
                <dt>Missing Required Logs</dt>
                <dd className="mono">
                  {certin && certin.checklist.missing_required_sources.length > 0
                    ? certin.checklist.missing_required_sources.join(', ')
                    : 'None'}
                </dd>
              </dl>
            </div>
          </section>
        );

      case 'pinned_searches':
        return (
          <section key={widgetId} className="panel stack-md phone-hide">
            <div className="panel-head" style={{ marginBottom: 0 }}>
              <h2>Pinned Saved Searches ({pinnedSearches.length})</h2>
              <button type="button" className="link-btn" onClick={() => onNavigate('logs')}>
                Manage in Log Explorer →
              </button>
            </div>
            {pinnedSearches.length === 0 ? (
              <p className="muted small-meta">
                Pin any Saved Search in Log Explorer to display a live shortcut widget here.
              </p>
            ) : (
              <div className="grid-2">
                {pinnedSearches.map((ss) => (
                  <div key={ss.id} className="token-box">
                    <div className="token-header">
                      <strong>{ss.name}</strong>
                      <div className="row-actions">
                        {pinnedCounts[ss.id] !== undefined ? (
                          <span className="tag-pill">{pinnedCounts[ss.id]} hits</span>
                        ) : null}
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => handleRunPinned(ss)}
                        >
                          Count
                        </button>
                        {onRunSavedDsl ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            onClick={() => onRunSavedDsl(ss.dsl)}
                          >
                            Open
                          </button>
                        ) : null}
                      </div>
                    </div>
                    <code className="mono muted small-meta">{ss.dsl_text}</code>
                  </div>
                ))}
              </div>
            )}
          </section>
        );
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Security Overview</h1>
          <p className="muted">
            Role-tailored {persona.toUpperCase()} view over the last {timeRange}.
          </p>
        </div>

        <div className="row-actions wrap">
          <div className="segmented" role="group" aria-label="Home persona switcher">
            {(
              [
                { id: 'analyst', label: 'Analyst' },
                { id: 'manager', label: 'Manager' },
                { id: 'ciso', label: 'CISO' },
              ] as Array<{ id: HomePersona; label: string }>
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                className={`seg-btn ${persona === p.id ? 'seg-btn-active' : ''}`}
                aria-pressed={persona === p.id}
                onClick={() => setPersona(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            aria-pressed={customizing}
            onClick={() => setCustomizing((v) => !v)}
          >
            {customizing ? 'Done Customizing' : 'Customize Layout'}
          </button>
        </div>
      </div>

      {customizing ? (
        <section className="panel stack-md" aria-label="Customize home widgets">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Customize {persona.toUpperCase()} Widgets</h2>
            <div className="row-actions wrap">
              <label className="field-inline small-meta">
                <input
                  type="checkbox"
                  checked={shareLayout}
                  onChange={(e) => setShareLayout(e.target.checked)}
                />
                <span>Share team layout</span>
              </label>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => setWidgets(defaultWidgetConfig(persona))}
              >
                Reset Default
              </button>
              <button
                type="button"
                className="btn btn-primary btn-xs"
                disabled={savingLayout}
                onClick={handleSaveLayout}
              >
                {savingLayout ? 'Saving...' : 'Save Layout'}
              </button>
            </div>
          </div>

          {layoutMsg ? <p className="muted small-meta">{layoutMsg}</p> : null}

          <div className="widget-config-grid">
            {widgets.map((w, idx) => (
              <div key={w.id} className="history-item saved-search-item">
                <label className="field-inline">
                  <input
                    type="checkbox"
                    checked={w.visible}
                    onChange={() => toggleWidget(w.id)}
                  />
                  <span>{WIDGET_LABELS[w.id]}</span>
                </label>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    disabled={idx === 0}
                    onClick={() => moveWidget(idx, -1)}
                    aria-label={`Move ${WIDGET_LABELS[w.id]} up`}
                  >
                    ↑
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    disabled={idx === widgets.length - 1}
                    onClick={() => moveWidget(idx, 1)}
                    aria-label={`Move ${WIDGET_LABELS[w.id]} down`}
                  >
                    ↓
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {widgets.filter((w) => w.visible).map((w) => renderWidget(w.id))}
    </div>
  );
}
