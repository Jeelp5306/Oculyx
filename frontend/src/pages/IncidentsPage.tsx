import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink, normalizeEntityType } from '../components/EntityLink';
import { ExplainPanel } from '../components/ExplainPanel';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { IncidentDetail, IncidentRecord, IncidentStatus, Severity, UserRole } from '../types';
import { canMutateAnalyst } from '../utils/format';
import { useListNavigation } from '../utils/useListNavigation';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const INCIDENT_STATUSES: IncidentStatus[] = ['open', 'investigating', 'resolved', 'closed'];

export function IncidentsPage({
  userRole,
  refreshTick,
  initialQuery = '',
  onOpenAlert,
  shortcutsEnabled = true,
}: {
  userRole: UserRole;
  refreshTick: number;
  initialQuery?: string;
  onOpenAlert: (alertId: string) => void;
  shortcutsEnabled?: boolean;
}) {
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | ''>('');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [query, setQuery] = useState(initialQuery);
  const [sortBy, setSortBy] = useState<'severity' | 'recent'>('severity');

  const [items, setItems] = useState<IncidentRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [mergeSelectedIds, setMergeSelectedIds] = useState<string[]>([]);
  const [mergeTargetId, setMergeTargetId] = useState<string>('');
  const [splitAlertIds, setSplitAlertIds] = useState<string[]>([]);
  const [splitTitle, setSplitTitle] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [mutating, setMutating] = useState(false);

  const canEdit = canMutateAnalyst(userRole);

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
    }
  }, [initialQuery]);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getIncidents({
        status: statusFilter,
        severity: severityFilter,
        q: query,
      });
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load incidents.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, query]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents, refreshTick]);

  const sortedItems = useMemo(() => {
    const copy = [...items];
    if (sortBy === 'severity') {
      copy.sort((a, b) => {
        const sr = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
        if (sr !== 0) return sr;
        return b.last_seen.localeCompare(a.last_seen);
      });
    } else {
      copy.sort((a, b) => b.last_seen.localeCompare(a.last_seen));
    }
    return copy;
  }, [items, sortBy]);

  useEffect(() => {
    if (sortedItems.length === 0) {
      setSelectedId(null);
      setDetail(null);
      return;
    }
    if (!selectedId || !sortedItems.some((i) => i.id === selectedId)) {
      setSelectedId(sortedItems[0].id);
    }
  }, [sortedItems, selectedId]);

  const loadDetail = useCallback(async (id: string) => {
    setDetailLoading(true);
    setDetailError(null);
    setSplitAlertIds([]);
    setSplitTitle('');
    try {
      const res = await api.getIncidentDetail(id);
      setDetail(res);
    } catch (err) {
      setDetailError(err instanceof ApiError ? err.message : 'Failed to load incident detail.');
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedId) {
      loadDetail(selectedId);
    }
  }, [selectedId, loadDetail, refreshTick]);

  const { activeIndex } = useListNavigation(
    sortedItems.length,
    (idx) => {
      const inc = sortedItems[idx];
      if (inc) setSelectedId(inc.id);
    },
    shortcutsEnabled,
  );

  function toggleMergeSelect(id: string) {
    setMergeSelectedIds((prev) => {
      const next = prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id];
      if (next.length > 0 && !next.includes(mergeTargetId)) {
        setMergeTargetId(next[0]);
      } else if (next.length === 0) {
        setMergeTargetId('');
      }
      return next;
    });
  }

  async function handleMerge() {
    if (mergeSelectedIds.length < 2) return;
    const target = mergeTargetId && mergeSelectedIds.includes(mergeTargetId) ? mergeTargetId : mergeSelectedIds[0];
    const sources = mergeSelectedIds.filter((id) => id !== target);
    setMutating(true);
    setActionError(null);
    setActionMsg(null);
    try {
      await api.mergeIncidents(target, sources);
      setMergeSelectedIds([]);
      setMergeTargetId('');
      setSelectedId(target);
      setActionMsg(`Merged ${sources.length} incident(s) into ${target}.`);
      await loadIncidents();
      await loadDetail(target);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to merge incidents.');
    } finally {
      setMutating(false);
    }
  }

  async function handleStatusChange(nextStatus: IncidentStatus) {
    if (!detail) return;
    setMutating(true);
    setActionError(null);
    setActionMsg(null);
    try {
      await api.updateIncident(detail.id, { status: nextStatus });
      setActionMsg(`Incident status updated to ${nextStatus}.`);
      await loadIncidents();
      await loadDetail(detail.id);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to update incident.');
    } finally {
      setMutating(false);
    }
  }

  async function handleSplit() {
    if (!detail || splitAlertIds.length === 0 || splitAlertIds.length >= detail.alerts.length) return;
    setMutating(true);
    setActionError(null);
    setActionMsg(null);
    try {
      const res = await api.splitIncident(detail.id, splitAlertIds, splitTitle);
      setActionMsg(`Created split incident ${res.new_incident.id}.`);
      await loadIncidents();
      await loadDetail(detail.id);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to split incident.');
    } finally {
      setMutating(false);
    }
  }

  const uniqueTactics = detail
    ? Array.from(new Set(detail.timeline.map((s) => s.tactic)))
    : [];
  const uniqueAttackIds = detail
    ? Array.from(new Set(detail.timeline.flatMap((s) => s.attack_ids)))
    : [];

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Incidents</h1>
          <p className="muted">
            Grouped MITRE ATT&amp;CK chains with chronological attack stories, merge/split, and redacted explanations.
          </p>
        </div>

        <div className="row-actions wrap">
          <div className="field-inline">
            <label htmlFor="inc-q">Filter</label>
            <input
              id="inc-q"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Title, story, ID, entity..."
              style={{ width: '210px' }}
            />
          </div>
          <select
            aria-label="Filter by incident status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as IncidentStatus | '')}
          >
            <option value="">All statuses</option>
            {INCIDENT_STATUSES.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter by incident severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | '')}
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            aria-label="Sort incidents"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'severity' | 'recent')}
          >
            <option value="severity">Severity + Latest</option>
            <option value="recent">Most Recent</option>
          </select>
        </div>
      </div>

      {canEdit && mergeSelectedIds.length >= 2 ? (
        <div className="panel row-actions wrap" role="region" aria-label="Merge selected incidents">
          <span>
            <strong>{mergeSelectedIds.length}</strong> incidents selected for merge
          </span>
          <label htmlFor="merge-target-select" className="muted small-meta">
            Target:
          </label>
          <select
            id="merge-target-select"
            value={mergeTargetId}
            onChange={(e) => setMergeTargetId(e.target.value)}
            style={{ width: 'auto' }}
          >
            {mergeSelectedIds.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
          <button type="button" className="btn btn-primary btn-sm" disabled={mutating} onClick={handleMerge}>
            {mutating ? 'Merging...' : 'Merge Selected'}
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => {
              setMergeSelectedIds([]);
              setMergeTargetId('');
            }}
          >
            Clear selection
          </button>
        </div>
      ) : null}

      {actionError ? (
        <div className="form-error" role="alert">
          {actionError}
        </div>
      ) : null}
      {actionMsg ? (
        <div className="panel small-meta" role="status">
          {actionMsg}
        </div>
      ) : null}

      <div className="incidents-split-grid">
        <section className="panel stack-md" aria-label="Incident chains list">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Incident Chains ({sortedItems.length})</h2>
            <span className="muted small-meta">j/k to navigate</span>
          </div>

          {loading && items.length === 0 ? (
            <SkeletonRows rows={6} />
          ) : error ? (
            <ErrorState message={error} onRetry={loadIncidents} />
          ) : sortedItems.length === 0 ? (
            <EmptyState
              title="No incidents found"
              description="Related alerts sharing users, hosts, or IPs will automatically group into incident chains."
            />
          ) : (
            <div className="stack-xs">
              {sortedItems.map((inc, idx) => {
                const isSelected = inc.id === selectedId;
                const isNavActive = idx === activeIndex;
                const isChecked = mergeSelectedIds.includes(inc.id);
                return (
                  <div
                    key={inc.id}
                    className={`incident-list-card ${isSelected ? 'incident-card-active' : ''} ${
                      isNavActive ? 'row-selected' : ''
                    }`}
                    onClick={() => setSelectedId(inc.id)}
                  >
                    <div className="incident-card-top">
                      <div className="badge-row">
                        {canEdit ? (
                          <input
                            type="checkbox"
                            aria-label={`Select ${inc.id} for merge`}
                            checked={isChecked}
                            onClick={(e) => e.stopPropagation()}
                            onChange={() => toggleMergeSelect(inc.id)}
                          />
                        ) : null}
                        <SeverityBadge severity={inc.severity} />
                        <span className="tag-pill mono">{inc.status}</span>
                        <span className="tag-pill">{inc.alert_count} alerts</span>
                      </div>
                      <span className="muted small-meta">
                        <Timestamp value={inc.last_seen} />
                      </span>
                    </div>
                    <div className="cell-title">{inc.title}</div>
                    <div className="muted mono small-meta">{inc.id}</div>
                    {inc.entities.length > 0 ? (
                      <div className="badge-row">
                        {inc.entities.slice(0, 4).map((ent, eIdx) => (
                          <EntityLink
                            key={`${ent.type}-${ent.value}-${eIdx}`}
                            type={normalizeEntityType(ent.type)}
                            value={ent.value}
                          />
                        ))}
                        {inc.entities.length > 4 ? (
                          <span className="muted small-meta">+{inc.entities.length - 4} more</span>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="panel stack-lg" aria-label="Incident detail">
          {!selectedId ? (
            <EmptyState
              title="Select an incident"
              description="Choose an incident chain from the left to inspect its timeline, entities, and explanation."
            />
          ) : detailLoading && !detail ? (
            <SkeletonRows rows={7} />
          ) : detailError ? (
            <ErrorState message={detailError} onRetry={() => loadDetail(selectedId)} />
          ) : detail ? (
            <>
              <div className="page-head">
                <div className="stack-xs">
                  <div className="badge-row">
                    <SeverityBadge severity={detail.severity} />
                    <span className="tag-pill mono">{detail.status}</span>
                    <span className="tag-pill mono">{detail.id}</span>
                  </div>
                  <h2>{detail.title}</h2>
                  <div className="muted small-meta">
                    First seen: <Timestamp value={detail.first_seen} /> · Last seen:{' '}
                    <Timestamp value={detail.last_seen} />
                  </div>
                </div>

                {canEdit ? (
                  <div className="field-inline">
                    <label htmlFor="inc-status-select">Status</label>
                    <select
                      id="inc-status-select"
                      value={detail.status}
                      disabled={mutating}
                      onChange={(e) => handleStatusChange(e.target.value as IncidentStatus)}
                    >
                      {INCIDENT_STATUSES.map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </select>
                  </div>
                ) : null}
              </div>

              <div className="stack-xs">
                <h3>Involved Entities ({detail.entities.length})</h3>
                {detail.entities.length === 0 ? (
                  <p className="muted small-meta">No entities extracted.</p>
                ) : (
                  <div className="badge-row">
                    {detail.entities.map((ent, idx) => (
                      <EntityLink
                        key={`${ent.type}-${ent.value}-${idx}`}
                        type={normalizeEntityType(ent.type)}
                        value={ent.value}
                      />
                    ))}
                  </div>
                )}
              </div>

              <ExplainPanel
                kind="incident"
                targetId={detail.id}
                tactics={uniqueTactics}
                attackIds={uniqueAttackIds}
              />

              <div className="stack-xs">
                <h3>Incident Story</h3>
                <pre className="mono-raw">{detail.story_text}</pre>
              </div>

              <div className="stack-md">
                <h3>Attack-Chain Timeline ({detail.timeline.length})</h3>
                {detail.timeline.length === 0 ? (
                  <p className="muted">No timeline steps recorded.</p>
                ) : (
                  <div className="timeline-list">
                    {detail.timeline.map((step) => (
                      <div key={`${step.step}-${step.alert_id}`} className="timeline-step">
                        <div className="timeline-step-head">
                          <span className="tag-pill mono">Step {step.step}</span>
                          <span className="tag-pill">{step.tactic}</span>
                          <SeverityBadge severity={step.severity} />
                          <Timestamp value={step.timestamp} />
                        </div>
                        <div className="cell-title">{step.summary}</div>
                        <div className="badge-row small-meta muted">
                          <EntityLink type="host" value={step.device_hostname} />
                          {step.user ? <EntityLink type="user" value={step.user} /> : null}
                          {step.attack_ids.map((id) => (
                            <span key={id} className="tag-pill mono">
                              {id}
                            </span>
                          ))}
                          <span>{step.event_ids.length} event(s)</span>
                          <button
                            type="button"
                            className="link-btn"
                            onClick={() => onOpenAlert(step.alert_id)}
                          >
                            Inspect alert ({step.alert_id}) →
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="stack-md">
                <div className="panel-head" style={{ marginBottom: 0 }}>
                  <h3>Grouped Alerts ({detail.alerts.length})</h3>
                  {canEdit && detail.alerts.length > 1 ? (
                    <span className="muted small-meta">
                      Select a subset of alerts to split into a new incident
                    </span>
                  ) : null}
                </div>

                {canEdit && detail.alerts.length > 1 && splitAlertIds.length > 0 ? (
                  <div className="row-actions wrap token-box">
                    <input
                      type="text"
                      value={splitTitle}
                      onChange={(e) => setSplitTitle(e.target.value)}
                      placeholder="Optional title for split incident..."
                      style={{ maxWidth: '280px' }}
                    />
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={mutating || splitAlertIds.length >= detail.alerts.length}
                      onClick={handleSplit}
                    >
                      Split {splitAlertIds.length} Alert(s)
                    </button>
                    {splitAlertIds.length >= detail.alerts.length ? (
                      <span className="muted small-meta">Leave at least 1 alert in the source incident.</span>
                    ) : null}
                  </div>
                ) : null}

                <div className="stack-xs">
                  {detail.alerts.map((al) => (
                    <div key={al.alert_id} className="history-item">
                      <div className="history-head">
                        {canEdit && detail.alerts.length > 1 ? (
                          <input
                            type="checkbox"
                            aria-label={`Select alert ${al.alert_id} for split`}
                            checked={splitAlertIds.includes(al.alert_id)}
                            onChange={() =>
                              setSplitAlertIds((prev) =>
                                prev.includes(al.alert_id)
                                  ? prev.filter((x) => x !== al.alert_id)
                                  : [...prev, al.alert_id],
                              )
                            }
                          />
                        ) : null}
                        <SeverityBadge severity={al.severity} />
                        <button
                          type="button"
                          className="link-btn text-left"
                          onClick={() => onOpenAlert(al.alert_id)}
                        >
                          {al.rule_title}
                        </button>
                        <span className="muted mono small-meta">×{al.count}</span>
                        <EntityLink type="host" value={al.device_hostname || al.device_id} />
                        {al.user ? <EntityLink type="user" value={al.user} /> : null}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : null}
        </section>
      </div>
    </div>
  );
}
