import { useCallback, useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import type { EntityProfile, EntityTimelineItem, NormalizedEvent } from '../types';
import { EntityLink, type SelectedEntity } from './EntityLink';
import { SeverityBadge } from './SeverityBadge';
import { AlertStatusBadge, EmptyState, ErrorState, SkeletonRows } from './StateBlocks';
import { Timestamp } from './Timestamp';

function eventsToTimeline(events: NormalizedEvent[]): EntityTimelineItem[] {
  return events.map((ev) => ({
    kind: 'event',
    timestamp: ev.event_time,
    id: ev.event_id,
    severity: ev.severity,
    title: `${ev.category}/${ev.action}`,
    summary: ev.message,
    device_id: ev.device.id,
    device_hostname: ev.device.hostname,
    user: ev.user,
    src_ip: ev.src_ip,
    source: ev.source,
  }));
}

export function EntityDrawer({
  entity,
  onClose,
  onSelectEntity,
  onPivotLogs,
  onPivotIncidents,
  onOpenAlert,
}: {
  entity: SelectedEntity | null;
  onClose: () => void;
  onSelectEntity: (next: SelectedEntity) => void;
  onPivotLogs: (entity: SelectedEntity) => void;
  onPivotIncidents: (query: string) => void;
  onOpenAlert: (alertId: string) => void;
}) {
  const [profile, setProfile] = useState<EntityProfile | null>(null);
  const [processTimeline, setProcessTimeline] = useState<EntityTimelineItem[]>([]);
  const [timelineOrder, setTimelineOrder] = useState<'asc' | 'desc'>('desc');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadEntity = useCallback(async (target: SelectedEntity) => {
    setLoading(true);
    setError(null);
    setCopied(false);
    setProfile(null);
    setProcessTimeline([]);
    try {
      if (target.type === 'process') {
        const res = await api.dslSearch({
          filters: [{ field: 'q', op: 'contains', value: target.value }],
          time_range: '7d',
          limit: 100,
          sort: 'desc',
        });
        setProcessTimeline(eventsToTimeline(res.results));
      } else {
        const data = await api.getEntityProfile(target.type, target.value, 500);
        setProfile(data);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to investigate entity.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!entity) return;
    loadEntity(entity);
  }, [entity, loadEntity]);

  useEffect(() => {
    if (!entity) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [entity, onClose]);

  if (!entity) return null;

  async function handleCopy() {
    if (!entity) return;
    try {
      await navigator.clipboard.writeText(entity.value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  const rawAsset = profile?.asset_info
    ? Array.isArray(profile.asset_info)
      ? profile.asset_info[0]
      : profile.asset_info
    : null;
  const assetCriticality = rawAsset ? Number(rawAsset['criticality'] ?? 0) : 0;
  const assetHoldsPii = rawAsset ? Boolean(rawAsset['holds_personal_data']) : false;
  const assetEnv = rawAsset && rawAsset['environment'] ? String(rawAsset['environment']) : null;

  const baseTimeline = entity.type === 'process' ? processTimeline : (profile?.timeline ?? []);
  const orderedTimeline =
    timelineOrder === 'asc'
      ? [...baseTimeline].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
      : [...baseTimeline].sort((a, b) => b.timestamp.localeCompare(a.timestamp));

  return (
    <div className="drawer-backdrop drawer-backdrop-top" onClick={onClose}>
      <aside
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Entity investigation"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div className="stack-xs">
            <div className="badge-row">
              <span className="tag-pill mono">{entity.type.toUpperCase()}</span>
              {profile ? (
                <span
                  className={`status-pill ${
                    profile.intel_verdict.verdict === 'malicious' ? 'status-revoked' : 'tag-pill'
                  }`}
                >
                  Intel: {profile.intel_verdict.verdict}
                  {profile.intel_verdict.verdict === 'malicious'
                    ? ` (${profile.intel_verdict.max_confidence}%)`
                    : ''}
                </span>
              ) : null}
              {rawAsset ? (
                <span className="tag-pill">
                  Asset Crit {assetCriticality}/5{assetEnv ? ` · ${assetEnv}` : ''}
                  {assetHoldsPii ? ' · DPDP PII' : ''}
                </span>
              ) : null}
            </div>
            <h2 className="mono break-all">{entity.value}</h2>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close entity drawer">
            ✕
          </button>
        </div>

        <div className="drawer-body">
          <div className="row-actions wrap drawer-pivot-bar">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onPivotLogs(entity)}
            >
              Filter logs
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onPivotIncidents(entity.value)}
            >
              View related incidents
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleCopy}>
              {copied ? 'Copied!' : 'Copy value'}
            </button>
          </div>

          {loading ? <SkeletonRows rows={6} /> : null}
          {error ? <ErrorState message={error} onRetry={() => loadEntity(entity)} /> : null}

          {!loading && !error ? (
            <div className="stack-lg">
              {profile ? (
                <>
                  <section className="drawer-section">
                    <h3>Entity Summary</h3>
                    <div className="health-summary-row">
                      <div className="health-stat">
                        <span className="muted">Events</span>
                        <strong>{profile.summary.event_count}</strong>
                      </div>
                      <div className="health-stat">
                        <span className="muted">Alerts</span>
                        <strong>{profile.summary.alert_count}</strong>
                      </div>
                      <div className="health-stat">
                        <span className="muted">Open Alerts</span>
                        <strong>{profile.summary.open_alerts}</strong>
                      </div>
                      <div className="health-stat">
                        <span className="muted">Incidents</span>
                        <strong>{profile.summary.incident_count}</strong>
                      </div>
                    </div>

                    <dl className="kv-grid">
                      <dt>First seen</dt>
                      <dd>
                        {profile.summary.first_seen ? (
                          <Timestamp value={profile.summary.first_seen} />
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </dd>
                      <dt>Last seen</dt>
                      <dd>
                        {profile.summary.last_seen ? (
                          <Timestamp value={profile.summary.last_seen} />
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </dd>
                      {profile.geo ? (
                        <>
                          <dt>Geo / ASN</dt>
                          <dd className="mono">
                            {profile.geo.is_internal
                              ? 'Internal / RFC1918'
                              : `${profile.geo.city || 'Unknown'}, ${profile.geo.country_name || profile.geo.country || '—'}`}
                            {profile.geo.asn || profile.geo.org
                              ? ` · ${profile.geo.asn || ''} ${profile.geo.org || ''}`
                              : ''}
                          </dd>
                        </>
                      ) : null}
                    </dl>
                  </section>

                  {profile.top_peers.ips.length > 0 ||
                  profile.top_peers.users.length > 0 ||
                  profile.top_peers.hosts.length > 0 ? (
                    <section className="drawer-section">
                      <h3>Top Connected Peers</h3>
                      <div className="stack-xs">
                        {profile.top_peers.hosts.length > 0 ? (
                          <div className="badge-row">
                            <span className="muted small-meta">Hosts:</span>
                            {profile.top_peers.hosts.map((p) => (
                              <EntityLink
                                key={`h-${p.value}`}
                                type="host"
                                value={p.value}
                                label={`${p.value} (${p.count})`}
                                onSelect={onSelectEntity}
                              />
                            ))}
                          </div>
                        ) : null}
                        {profile.top_peers.users.length > 0 ? (
                          <div className="badge-row">
                            <span className="muted small-meta">Users:</span>
                            {profile.top_peers.users.map((p) => (
                              <EntityLink
                                key={`u-${p.value}`}
                                type="user"
                                value={p.value}
                                label={`${p.value} (${p.count})`}
                                onSelect={onSelectEntity}
                              />
                            ))}
                          </div>
                        ) : null}
                        {profile.top_peers.ips.length > 0 ? (
                          <div className="badge-row">
                            <span className="muted small-meta">IPs:</span>
                            {profile.top_peers.ips.map((p) => (
                              <EntityLink
                                key={`ip-${p.value}`}
                                type="ip"
                                value={p.value}
                                label={`${p.value} (${p.count})`}
                                onSelect={onSelectEntity}
                              />
                            ))}
                          </div>
                        ) : null}
                      </div>
                    </section>
                  ) : null}

                  {profile.related_incidents.length > 0 ? (
                    <section className="drawer-section">
                      <h3>Related Incidents ({profile.related_incidents.length})</h3>
                      <div className="stack-xs">
                        {profile.related_incidents.map((inc) => (
                          <div key={inc.id} className="history-item">
                            <div className="history-head">
                              <SeverityBadge severity={inc.severity} />
                              <span className="tag-pill mono">{inc.status}</span>
                              <button
                                type="button"
                                className="link-btn text-left"
                                onClick={() => onPivotIncidents(inc.id)}
                              >
                                {inc.title}
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </section>
                  ) : null}

                  {profile.related_alerts.length > 0 ? (
                    <section className="drawer-section">
                      <h3>Related Alerts ({profile.related_alerts.length})</h3>
                      <div className="stack-xs">
                        {profile.related_alerts.slice(0, 10).map((al) => (
                          <div key={al.alert_id} className="history-item">
                            <div className="history-head">
                              <SeverityBadge severity={al.severity} />
                              <AlertStatusBadge status={al.status} />
                              <button
                                type="button"
                                className="link-btn text-left"
                                onClick={() => onOpenAlert(al.alert_id)}
                              >
                                {al.rule_title}
                              </button>
                              <span className="muted small-meta">×{al.count}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </section>
                  ) : null}
                </>
              ) : (
                <section className="drawer-section">
                  <h3>Process Match Summary (Last 7d)</h3>
                  <p className="muted">
                    Showing up to 100 recent events matching process command or message{' '}
                    <span className="mono">{entity.value}</span>.
                  </p>
                </section>
              )}

              <section className="drawer-section">
                <div className="panel-head">
                  <h3>Chronological Timeline ({orderedTimeline.length})</h3>
                  <div className="segmented" role="group" aria-label="Timeline sort order">
                    <button
                      type="button"
                      className={`seg-btn ${timelineOrder === 'desc' ? 'seg-btn-active' : ''}`}
                      onClick={() => setTimelineOrder('desc')}
                    >
                      Newest
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${timelineOrder === 'asc' ? 'seg-btn-active' : ''}`}
                      onClick={() => setTimelineOrder('asc')}
                    >
                      Oldest
                    </button>
                  </div>
                </div>

                {orderedTimeline.length === 0 ? (
                  <EmptyState
                    title="No timeline activity found"
                    description="No events or alerts were recorded for this entity."
                  />
                ) : (
                  <div className="stack-md">
                    {orderedTimeline.slice(0, 100).map((item) => (
                      <div key={`${item.kind}-${item.id}`} className="event-card">
                        <div className="event-card-head">
                          <span className="tag-pill mono">{item.kind.toUpperCase()}</span>
                          <SeverityBadge severity={item.severity} />
                          <span className="cell-title">{item.title}</span>
                          <Timestamp value={item.timestamp} />
                        </div>
                        <p className="event-msg">{item.summary}</p>
                        <div className="badge-row small-meta muted">
                          {item.device_hostname ? (
                            <EntityLink
                              type="host"
                              value={item.device_hostname}
                              onSelect={onSelectEntity}
                            />
                          ) : null}
                          {item.user ? (
                            <EntityLink type="user" value={item.user} onSelect={onSelectEntity} />
                          ) : null}
                          {item.src_ip ? (
                            <EntityLink type="ip" value={item.src_ip} onSelect={onSelectEntity} />
                          ) : null}
                          {item.kind === 'alert' ? (
                            <button
                              type="button"
                              className="link-btn"
                              onClick={() => onOpenAlert(item.id)}
                            >
                              Open alert →
                            </button>
                          ) : null}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
