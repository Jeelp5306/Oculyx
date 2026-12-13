import { Fragment, useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { SeverityBadge, SeverityIcon } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { DeviceOS, LogFilters, NormalizedEvent, Severity, TimeRangeKey } from '../types';
import {
  computeTimeRange,
  explainSeverity,
  formatNumber,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
} from '../utils/format';

export function LogExplorerPage({
  filters,
  onFiltersChange,
  timeRange,
  onTimeRangeChange,
  severityCounts,
  refreshTick,
}: {
  filters: LogFilters;
  onFiltersChange: (next: LogFilters) => void;
  timeRange: TimeRangeKey;
  onTimeRangeChange: (next: TimeRangeKey) => void;
  severityCounts: Record<Severity, number> | null;
  refreshTick: number;
}) {
  const [draft, setDraft] = useState<LogFilters>(filters);
  const [items, setItems] = useState<NormalizedEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setDraft(filters);
  }, [filters]);

  const fetchEvents = useCallback(
    async (cursor: string | null = null, append = false) => {
      if (append) {
        setLoadingMore(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const { from, to } = computeTimeRange(timeRange);
        const res = await api.getEvents({
          from,
          to,
          filters,
          limit: 50,
          cursor,
        });
        setItems((prev) => (append ? [...prev, ...res.items] : res.items));
        setNextCursor(res.next_cursor);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Failed to query events.');
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [filters, timeRange],
  );

  useEffect(() => {
    fetchEvents(null, false);
  }, [fetchEvents, refreshTick]);

  function handleApply(e: FormEvent) {
    e.preventDefault();
    onFiltersChange(draft);
  }

  function handleReset() {
    const clean: LogFilters = {
      severity: '',
      os: '',
      device_id: '',
      user: '',
      src_ip: '',
      event_code: '',
      q: '',
    };
    setDraft(clean);
    onFiltersChange(clean);
  }

  function toggleExpand(eventId: string) {
    setExpandedIds((prev) => ({ ...prev, [eventId]: !prev[eventId] }));
  }

  const totalCount = severityCounts
    ? severityCounts.critical + severityCounts.high + severityCounts.medium + severityCounts.low
    : null;

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Log Explorer</h1>
          <p className="muted">
            Normalised Schema v1.0 events and raw payloads rendered strictly as plain text.
          </p>
        </div>
      </div>

      <div className="sev-tabs" role="tablist" aria-label="Filter logs by severity">
        <button
          type="button"
          role="tab"
          aria-selected={filters.severity === ''}
          className={`sev-tab ${filters.severity === '' ? 'sev-tab-active' : ''}`}
          onClick={() => onFiltersChange({ ...filters, severity: '' })}
        >
          <span>All</span>
          {totalCount !== null ? <span className="tab-count">{formatNumber(totalCount)}</span> : null}
        </button>
        {SEVERITY_ORDER.map((sev) => (
          <button
            key={sev}
            type="button"
            role="tab"
            aria-selected={filters.severity === sev}
            className={`sev-tab ${filters.severity === sev ? 'sev-tab-active' : ''}`}
            onClick={() => onFiltersChange({ ...filters, severity: sev })}
          >
            <span className={`sev-${sev} tab-sev-label`}>
              <SeverityIcon severity={sev} size={13} />
              <span>{SEVERITY_LABEL[sev]}</span>
            </span>
            {severityCounts ? (
              <span className="tab-count">{formatNumber(severityCounts[sev] || 0)}</span>
            ) : null}
          </button>
        ))}
      </div>

      <form onSubmit={handleApply} className="panel filter-bar" aria-label="Log filters">
        <div className="filter-grid">
          <div className="field">
            <label htmlFor="f-q">Plain-text search (q)</label>
            <input
              id="f-q"
              type="text"
              value={draft.q}
              onChange={(e) => setDraft({ ...draft, q: e.target.value })}
              placeholder="message, raw, command..."
            />
          </div>
          <div className="field">
            <label htmlFor="f-severity">Severity</label>
            <select
              id="f-severity"
              value={draft.severity}
              onChange={(e) => setDraft({ ...draft, severity: e.target.value as Severity | '' })}
            >
              <option value="">All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="f-os">OS</label>
            <select
              id="f-os"
              value={draft.os}
              onChange={(e) => setDraft({ ...draft, os: e.target.value as DeviceOS | '' })}
            >
              <option value="">All OS</option>
              <option value="linux">Linux</option>
              <option value="windows">Windows</option>
              <option value="macos">macOS</option>
              <option value="android">Android</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="f-device">Device ID</label>
            <input
              id="f-device"
              type="text"
              value={draft.device_id}
              onChange={(e) => setDraft({ ...draft, device_id: e.target.value })}
              placeholder="dev-0001"
            />
          </div>
          <div className="field">
            <label htmlFor="f-user">User</label>
            <input
              id="f-user"
              type="text"
              value={draft.user}
              onChange={(e) => setDraft({ ...draft, user: e.target.value })}
              placeholder="jdoe"
            />
          </div>
          <div className="field">
            <label htmlFor="f-ip">Source IP</label>
            <input
              id="f-ip"
              type="text"
              value={draft.src_ip}
              onChange={(e) => setDraft({ ...draft, src_ip: e.target.value })}
              placeholder="10.0.0.15"
            />
          </div>
          <div className="field">
            <label htmlFor="f-code">Event code</label>
            <input
              id="f-code"
              type="text"
              value={draft.event_code}
              onChange={(e) => setDraft({ ...draft, event_code: e.target.value })}
              placeholder="4625"
            />
          </div>
          <div className="field">
            <label htmlFor="f-time">Time window</label>
            <select
              id="f-time"
              value={timeRange}
              onChange={(e) => onTimeRangeChange(e.target.value as TimeRangeKey)}
            >
              <option value="1h">Last 1h</option>
              <option value="24h">Last 24h</option>
              <option value="7d">Last 7d</option>
            </select>
          </div>
        </div>
        <div className="row-actions">
          <button type="submit" className="btn btn-primary btn-sm">
            Apply Filters
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={handleReset}>
            Reset
          </button>
        </div>
      </form>

      <section className="panel">
        {loading && items.length === 0 ? (
          <SkeletonRows rows={7} />
        ) : error ? (
          <ErrorState message={error} onRetry={() => fetchEvents(null, false)} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No events match these filters"
            description="Adjust the time window or clear one of the active filters to inspect incoming events."
            action={
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleReset}>
                Clear all filters
              </button>
            }
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: '32px' }} aria-label="Expand row" />
                    <th>Time</th>
                    <th>Severity</th>
                    <th>Device</th>
                    <th>Source / Code</th>
                    <th>User</th>
                    <th>Src IP</th>
                    <th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((ev) => {
                    const isOpen = !!expandedIds[ev.event_id];
                    return (
                      <Fragment key={ev.event_id}>
                        <tr
                          className="clickable-row"
                          onClick={() => toggleExpand(ev.event_id)}
                        >
                          <td>
                            <button
                              type="button"
                              className="expand-btn"
                              aria-expanded={isOpen}
                              aria-label={isOpen ? 'Collapse event details' : 'Expand event details'}
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleExpand(ev.event_id);
                              }}
                            >
                              {isOpen ? '▾' : '▸'}
                            </button>
                          </td>
                          <td>
                            <Timestamp value={ev.event_time} />
                          </td>
                          <td>
                            <SeverityBadge severity={ev.severity} />
                          </td>
                          <td>
                            <div>{ev.device.hostname}</div>
                            <div className="muted mono small-meta">
                              {ev.device.id} · {ev.device.os}
                            </div>
                          </td>
                          <td className="mono">
                            <div>{ev.source}</div>
                            {ev.event_code ? <div className="muted small-meta">#{ev.event_code}</div> : null}
                          </td>
                          <td className="mono">{ev.user || '—'}</td>
                          <td className="mono">{ev.src_ip || '—'}</td>
                          <td className="msg-cell">
                            <code>{ev.message}</code>
                            {ev.flags.length > 0 ? (
                              <div className="badge-row">
                                {ev.flags.map((f) => (
                                  <span key={f} className="flag-pill mono">
                                    {f}
                                  </span>
                                ))}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr className="expanded-row">
                            <td colSpan={8}>
                              <div className="expanded-panel stack-md">
                                <dl className="kv-grid">
                                  <dt>Event ID</dt>
                                  <dd className="mono">{ev.event_id}</dd>
                                  <dt>Severity reason</dt>
                                  <dd>{explainSeverity(ev)}</dd>
                                  <dt>Ingest time</dt>
                                  <dd>
                                    <Timestamp value={ev.ingest_time} />
                                  </dd>
                                  <dt>Category / Action</dt>
                                  <dd className="mono">
                                    {ev.category} / {ev.action}
                                  </dd>
                                  {ev.target_user ? (
                                    <>
                                      <dt>Target user</dt>
                                      <dd className="mono">{ev.target_user}</dd>
                                    </>
                                  ) : null}
                                  {ev.group?.name || ev.group?.sid ? (
                                    <>
                                      <dt>Group</dt>
                                      <dd className="mono">
                                        {ev.group.name || ''} {ev.group.sid ? `(${ev.group.sid})` : ''}
                                      </dd>
                                    </>
                                  ) : null}
                                  {ev.object_name ? (
                                    <>
                                      <dt>Object</dt>
                                      <dd className="mono">{ev.object_name}</dd>
                                    </>
                                  ) : null}
                                  {ev.rule_ids.length > 0 ? (
                                    <>
                                      <dt>Matched rules</dt>
                                      <dd className="mono">{ev.rule_ids.join(', ')}</dd>
                                    </>
                                  ) : null}
                                </dl>

                                {ev.process?.command_line ? (
                                  <div className="stack-xs">
                                    <span className="muted">Process command line</span>
                                    <pre className="mono-raw">{ev.process.command_line}</pre>
                                  </div>
                                ) : null}

                                <div className="stack-xs">
                                  <span className="muted">Raw log (plain text)</span>
                                  <pre className="mono-raw">{ev.raw}</pre>
                                </div>
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {nextCursor ? (
              <div className="pagination-bar">
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={loadingMore}
                  onClick={() => fetchEvents(nextCursor, true)}
                >
                  {loadingMore ? 'Loading...' : 'Load more'}
                </button>
              </div>
            ) : null}
          </>
        )}
      </section>
    </div>
  );
}
