import { Fragment, useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink } from '../components/EntityLink';
import { SeverityBadge, SeverityIcon } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  DeviceOS,
  DSLField,
  DSLOp,
  DSLScalar,
  DSLTimeRange,
  LogFilters,
  NormalizedEvent,
  QueryDSL,
  QueryFilter,
  SavedSearchRecord,
  Severity,
  TimeRangeKey,
} from '../types';
import {
  computeTimeRange,
  explainSeverity,
  formatNumber,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
  triggerBlobDownload,
} from '../utils/format';
import { useListNavigation } from '../utils/useListNavigation';

const ALLOWED_DSL_FIELDS: DSLField[] = [
  'severity',
  'os',
  'device_id',
  'hostname',
  'user',
  'target_user',
  'src_ip',
  'event_code',
  'source',
  'category',
  'action',
  'q',
  'country',
  'external_ip',
];

const ALLOWED_DSL_OPS: DSLOp[] = ['eq', 'neq', 'contains', 'in'];

const NL_EXAMPLES = [
  'failed logins from outside India last 24h',
  'critical and high windows events last 7d',
  'encoded powershell last 24h',
  'sshd failed logins by root',
];

function filtersToDsl(filters: LogFilters, timeRange: TimeRangeKey): QueryDSL {
  const out: QueryFilter[] = [];
  if (filters.severity) out.push({ field: 'severity', op: 'eq', value: filters.severity });
  if (filters.os) out.push({ field: 'os', op: 'eq', value: filters.os });
  if (filters.device_id.trim()) out.push({ field: 'device_id', op: 'eq', value: filters.device_id.trim() });
  if (filters.user.trim()) out.push({ field: 'user', op: 'eq', value: filters.user.trim() });
  if (filters.src_ip.trim()) out.push({ field: 'src_ip', op: 'eq', value: filters.src_ip.trim() });
  if (filters.event_code.trim()) out.push({ field: 'event_code', op: 'eq', value: filters.event_code.trim() });
  if (filters.q.trim()) out.push({ field: 'q', op: 'contains', value: filters.q.trim() });
  return {
    filters: out,
    time_range: timeRange,
    limit: 50,
    sort: 'desc',
  };
}

function formatFilterValue(val: DSLScalar | DSLScalar[]): string {
  if (Array.isArray(val)) return val.map(String).join(', ');
  return String(val);
}

function parseFilterValue(field: DSLField, op: DSLOp, raw: string): DSLScalar | DSLScalar[] {
  if (op === 'in') {
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (field === 'external_ip') {
    return raw.trim().toLowerCase() === 'true';
  }
  return raw;
}

export function LogExplorerPage({
  filters,
  onFiltersChange,
  timeRange,
  onTimeRangeChange,
  severityCounts,
  refreshTick,
  initialDsl = null,
  onConsumedInitialDsl,
  shortcutsEnabled = true,
}: {
  filters: LogFilters;
  onFiltersChange: (next: LogFilters) => void;
  timeRange: TimeRangeKey;
  onTimeRangeChange: (next: TimeRangeKey) => void;
  severityCounts: Record<Severity, number> | null;
  refreshTick: number;
  initialDsl?: QueryDSL | null;
  onConsumedInitialDsl?: () => void;
  shortcutsEnabled?: boolean;
}) {
  const [draft, setDraft] = useState<LogFilters>(filters);
  const [items, setItems] = useState<NormalizedEvent[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // NL + DSL search state
  const [nlText, setNlText] = useState('');
  const [nlLoading, setNlLoading] = useState(false);
  const [nlError, setNlError] = useState<string | null>(null);
  const [nlSource, setNlSource] = useState<string | null>(null);
  const [dslMode, setDslMode] = useState(false);
  const [activeDsl, setActiveDsl] = useState<QueryDSL | null>(null);
  const [dslTextPreview, setDslTextPreview] = useState<string>('');
  const [dslTotal, setDslTotal] = useState<number | null>(null);

  // Saved searches state
  const [showSaved, setShowSaved] = useState(false);
  const [savedSearches, setSavedSearches] = useState<SavedSearchRecord[]>([]);
  const [savedLoading, setSavedLoading] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saveShared, setSaveShared] = useState(false);
  const [savePin, setSavePin] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savingSearch, setSavingSearch] = useState(false);

  useEffect(() => {
    setDraft(filters);
  }, [filters]);

  const loadSavedSearches = useCallback(async () => {
    setSavedLoading(true);
    try {
      const res = await api.getSavedSearches();
      setSavedSearches(res.items);
    } catch {
      // Non-fatal
    } finally {
      setSavedLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSavedSearches();
  }, [loadSavedSearches, refreshTick]);

  const fetchEvents = useCallback(
    async (cursor: string | null = null, append = false) => {
      if (dslMode) return;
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
    [filters, timeRange, dslMode],
  );

  useEffect(() => {
    if (initialDsl) {
      runDslQuery(initialDsl);
      onConsumedInitialDsl?.();
    }
  }, [initialDsl]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!dslMode) {
      fetchEvents(null, false);
    }
  }, [fetchEvents, refreshTick, dslMode]);

  const toggleExpand = useCallback((eventId: string) => {
    setExpandedIds((prev) => ({ ...prev, [eventId]: !prev[eventId] }));
  }, []);

  const { activeIndex } = useListNavigation(
    items.length,
    (idx) => {
      const ev = items[idx];
      if (ev) toggleExpand(ev.event_id);
    },
    shortcutsEnabled,
  );

  function handleApply(e: FormEvent) {
    e.preventDefault();
    setDslMode(false);
    setActiveDsl(null);
    setDslTextPreview('');
    setDslTotal(null);
    setNlSource(null);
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
    setDslMode(false);
    setActiveDsl(null);
    setDslTextPreview('');
    setDslTotal(null);
    setNlSource(null);
    setNlError(null);
    setNlText('');
    setDraft(clean);
    onFiltersChange(clean);
  }

  async function runNlSearch(textOverride?: string) {
    const phrase = (textOverride ?? nlText).trim();
    if (!phrase) {
      setNlError('Enter a natural-language search phrase.');
      return;
    }
    if (textOverride !== undefined) setNlText(textOverride);
    setNlLoading(true);
    setNlError(null);
    setError(null);
    try {
      const res = await api.nlSearch(phrase);
      setDslMode(true);
      setActiveDsl(res.dsl);
      setDslTextPreview(res.dsl_text);
      setDslTotal(res.total);
      setNlSource(res.source);
      setItems(res.results);
      setNextCursor(null);
    } catch (err) {
      setNlError(err instanceof ApiError ? err.message : 'Unable to translate search query.');
    } finally {
      setNlLoading(false);
    }
  }

  async function runDslQuery(dslToRun: QueryDSL) {
    setLoading(true);
    setError(null);
    setNlError(null);
    try {
      const res = await api.dslSearch(dslToRun);
      setDslMode(true);
      setActiveDsl(res.dsl);
      setDslTextPreview(res.dsl_text);
      setDslTotal(res.total);
      setItems(res.results);
      setNextCursor(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid Query DSL or search failed.');
    } finally {
      setLoading(false);
    }
  }

  function updateDslFilter(index: number, patch: Partial<QueryFilter>) {
    if (!activeDsl) return;
    const nextFilters = activeDsl.filters.map((f, i) => {
      if (i !== index) return f;
      const updated = { ...f, ...patch };
      if (patch.field === 'external_ip' && updated.op === 'in') {
        updated.op = 'eq';
      }
      if (patch.field === 'external_ip' && typeof updated.value !== 'boolean') {
        updated.value = true;
      }
      if (patch.op === 'in' && !Array.isArray(updated.value)) {
        updated.value = String(updated.value)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      }
      if (patch.op && patch.op !== 'in' && Array.isArray(updated.value)) {
        updated.value = updated.value[0] ?? '';
      }
      return updated;
    });
    setActiveDsl({ ...activeDsl, filters: nextFilters });
  }

  function addDslFilter() {
    const base = activeDsl ?? filtersToDsl(draft, timeRange);
    setDslMode(true);
    setActiveDsl({
      ...base,
      filters: [...base.filters, { field: 'q', op: 'contains', value: '' }],
    });
  }

  function removeDslFilter(index: number) {
    if (!activeDsl) return;
    setActiveDsl({
      ...activeDsl,
      filters: activeDsl.filters.filter((_, i) => i !== index),
    });
  }

  async function handleSaveSearch(e: FormEvent) {
    e.preventDefault();
    if (!saveName.trim()) {
      setSaveError('Please provide a name for this saved search.');
      return;
    }
    setSavingSearch(true);
    setSaveError(null);
    try {
      const dslToSave = activeDsl ?? filtersToDsl(draft, timeRange);
      await api.createSavedSearch({
        name: saveName.trim(),
        dsl: dslToSave,
        shared: saveShared,
        pin_as_widget: savePin,
      });
      setSaveName('');
      setSaveShared(false);
      setSavePin(false);
      await loadSavedSearches();
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : 'Failed to save search.');
    } finally {
      setSavingSearch(false);
    }
  }

  async function handleDeleteSaved(id: string) {
    try {
      await api.deleteSavedSearch(id);
      await loadSavedSearches();
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : 'Failed to delete saved search.');
    }
  }

  const totalCount = severityCounts
    ? severityCounts.critical + severityCounts.high + severityCounts.medium + severityCounts.low
    : null;

  function exportLogsCsv() {
    const header = ['event_id', 'event_time', 'severity', 'device', 'os', 'source', 'event_code', 'user', 'src_ip', 'message'];
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = items.map((ev) =>
      [ev.event_id, ev.event_time, ev.severity, ev.device.hostname || ev.device.id, ev.device.os, ev.source, ev.event_code || '', ev.user || '', ev.src_ip || '', ev.message]
        .map(esc)
        .join(','),
    );
    triggerBlobDownload(new Blob([[header.join(','), ...rows].join('\n')], { type: 'text/csv;charset=utf-8' }), 'oculyx-logs.csv');
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <div className="badge-row">
            <h1>Log Explorer</h1>
            {totalCount !== null ? (
              <span className="live-count-pill">
                <span className="live-dot live-dot-on" aria-hidden="true" />
                <span className="mono">{formatNumber(totalCount)} events</span>
              </span>
            ) : null}
          </div>
          <p className="muted">
            Natural-language search with editable Query DSL, saved views, and plain-text Schema v1.0 logs.
          </p>
        </div>

        <div className="row-actions wrap">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={exportLogsCsv}
            disabled={items.length === 0}
          >
            Export CSV
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setShowSaved((v) => !v)}
          >
            {showSaved ? 'Hide Saved' : `Saved Searches (${savedSearches.length})`}
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={addDslFilter}>
            {dslMode ? '+ Add DSL Condition' : 'Query DSL Builder'}
          </button>
        </div>
      </div>

      {/* Natural Language Search Bar (F1.4) */}
      <section className="panel stack-md" aria-label="Natural-language search">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            runNlSearch();
          }}
          className="nl-search-row"
        >
          <label htmlFor="nl-search-input" className="sr-only">
            Natural-language search
          </label>
          <input
            id="nl-search-input"
            type="search"
            value={nlText}
            onChange={(e) => setNlText(e.target.value)}
            placeholder='Ask in plain English, e.g. "failed logins from outside India yesterday"'
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={nlLoading}>
            {nlLoading ? 'Translating...' : 'Ask / Translate'}
          </button>
        </form>

        <div className="badge-row">
          <span className="muted small-meta">Examples:</span>
          {NL_EXAMPLES.map((ex) => (
            <button
              key={ex}
              type="button"
              className="chip-btn small-meta"
              onClick={() => runNlSearch(ex)}
            >
              {ex}
            </button>
          ))}
        </div>

        {nlError ? (
          <div className="form-error" role="alert">
            Translation failed: {nlError}
          </div>
        ) : null}

        {dslMode && activeDsl ? (
          <div className="token-box stack-md" aria-label="Editable Query DSL">
            <div className="panel-head" style={{ marginBottom: 0 }}>
              <div className="badge-row">
                <span className="tag-pill tag-accent">Query DSL</span>
                {nlSource ? <span className="tag-pill">Translator: {nlSource}</span> : null}
                {dslTotal !== null ? <span className="tag-pill">{dslTotal} match(es)</span> : null}
                {dslTextPreview ? <code className="mono muted">{dslTextPreview}</code> : null}
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => {
                  setDslMode(false);
                  setActiveDsl(null);
                  setDslTextPreview('');
                  setDslTotal(null);
                }}
              >
                Exit DSL mode
              </button>
            </div>

            <div className="stack-xs">
              {activeDsl.filters.map((f, idx) => (
                <div key={idx} className="dsl-filter-row">
                  <select
                    aria-label="DSL field"
                    value={f.field}
                    onChange={(e) => updateDslFilter(idx, { field: e.target.value as DSLField })}
                  >
                    {ALLOWED_DSL_FIELDS.map((fld) => (
                      <option key={fld} value={fld}>
                        {fld}
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="DSL operator"
                    value={f.op}
                    onChange={(e) => updateDslFilter(idx, { op: e.target.value as DSLOp })}
                  >
                    {ALLOWED_DSL_OPS.filter((op) => !(f.field === 'external_ip' && op === 'in')).map((op) => (
                      <option key={op} value={op}>
                        {op}
                      </option>
                    ))}
                  </select>

                  {f.field === 'external_ip' ? (
                    <select
                      aria-label="External IP value"
                      value={String(f.value)}
                      onChange={(e) =>
                        updateDslFilter(idx, { value: e.target.value === 'true' })
                      }
                    >
                      <option value="true">true</option>
                      <option value="false">false</option>
                    </select>
                  ) : (
                    <input
                      aria-label="DSL value"
                      type="text"
                      value={formatFilterValue(f.value)}
                      onChange={(e) =>
                        updateDslFilter(idx, {
                          value: parseFilterValue(f.field, f.op, e.target.value),
                        })
                      }
                      placeholder={f.op === 'in' ? 'comma-separated values' : 'value'}
                    />
                  )}

                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => removeDslFilter(idx)}
                    aria-label="Remove condition"
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>

            <div className="row-actions wrap">
              <div className="field-inline">
                <label htmlFor="dsl-tr" className="muted small-meta">
                  Range
                </label>
                <select
                  id="dsl-tr"
                  value={activeDsl.time_range}
                  onChange={(e) =>
                    setActiveDsl({ ...activeDsl, time_range: e.target.value as DSLTimeRange })
                  }
                >
                  {(['15m', '1h', '6h', '24h', '7d', '30d'] as DSLTimeRange[]).map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field-inline">
                <label htmlFor="dsl-sort" className="muted small-meta">
                  Sort
                </label>
                <select
                  id="dsl-sort"
                  value={activeDsl.sort}
                  onChange={(e) =>
                    setActiveDsl({ ...activeDsl, sort: e.target.value as 'asc' | 'desc' })
                  }
                >
                  <option value="desc">Newest first</option>
                  <option value="asc">Oldest first</option>
                </select>
              </div>

              <button type="button" className="btn btn-secondary btn-xs" onClick={addDslFilter}>
                + Condition
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => runDslQuery(activeDsl)}
              >
                Run DSL Query
              </button>
            </div>
          </div>
        ) : null}
      </section>

      {/* Saved Searches Drawer/Panel (F6.2) */}
      {showSaved ? (
        <section className="panel stack-md" aria-label="Saved searches">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Saved Searches</h2>
            <span className="muted small-meta">Save current DSL or filters for 1-click replay or Home pinning</span>
          </div>

          <form onSubmit={handleSaveSearch} className="row-actions wrap">
            <input
              type="text"
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder="Saved search name (e.g. External Brute Force)"
              style={{ maxWidth: '280px' }}
            />
            <label className="field-inline small-meta">
              <input
                type="checkbox"
                checked={saveShared}
                onChange={(e) => setSaveShared(e.target.checked)}
              />
              <span>Share with team</span>
            </label>
            <label className="field-inline small-meta">
              <input
                type="checkbox"
                checked={savePin}
                onChange={(e) => setSavePin(e.target.checked)}
              />
              <span>Pin to Home</span>
            </label>
            <button type="submit" className="btn btn-primary btn-sm" disabled={savingSearch}>
              {savingSearch ? 'Saving...' : 'Save Current Query'}
            </button>
          </form>

          {saveError ? (
            <div className="form-error" role="alert">
              {saveError}
            </div>
          ) : null}

          {savedLoading && savedSearches.length === 0 ? (
            <SkeletonRows rows={2} />
          ) : savedSearches.length === 0 ? (
            <p className="muted small-meta">No saved searches yet.</p>
          ) : (
            <div className="stack-xs">
              {savedSearches.map((ss) => (
                <div key={ss.id} className="history-item saved-search-item">
                  <div className="stack-xs">
                    <div className="badge-row">
                      <strong>{ss.name}</strong>
                      {ss.shared ? <span className="tag-pill">Shared</span> : null}
                      {ss.pin_as_widget ? <span className="tag-pill tag-accent">Pinned</span> : null}
                      <span className="muted small-meta">by {ss.owner_username}</span>
                    </div>
                    <code className="mono muted small-meta">{ss.dsl_text}</code>
                  </div>
                  <div className="row-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => runDslQuery(ss.dsl)}
                    >
                      Run
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => handleDeleteSaved(ss.id)}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : null}

      <div className="sev-tabs" role="tablist" aria-label="Filter logs by severity">
        <button
          type="button"
          role="tab"
          aria-selected={filters.severity === ''}
          className={`sev-tab ${filters.severity === '' ? 'sev-tab-active' : ''}`}
          onClick={() => {
            setDslMode(false);
            onFiltersChange({ ...filters, severity: '' });
          }}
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
            onClick={() => {
              setDslMode(false);
              onFiltersChange({ ...filters, severity: sev });
            }}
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
              onChange={(e) => {
                setDslMode(false);
                onTimeRangeChange(e.target.value as TimeRangeKey);
              }}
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
          <ErrorState
            message={error}
            onRetry={() => (dslMode && activeDsl ? runDslQuery(activeDsl) : fetchEvents(null, false))}
          />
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
                  {items.map((ev, idx) => {
                    const isOpen = !!expandedIds[ev.event_id];
                    return (
                      <Fragment key={ev.event_id}>
                        <tr
                          className={`clickable-row ${idx === activeIndex ? 'row-selected' : ''}`}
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
                            <EntityLink type="host" value={ev.device.hostname || ev.device.id} />
                            <div className="muted mono small-meta">
                              {ev.device.id} · {ev.device.os}
                            </div>
                          </td>
                          <td className="mono">
                            <div>{ev.source}</div>
                            {ev.event_code ? <div className="muted small-meta">#{ev.event_code}</div> : null}
                          </td>
                          <td>
                            {ev.user ? <EntityLink type="user" value={ev.user} /> : <span className="muted">—</span>}
                          </td>
                          <td>
                            {ev.src_ip ? <EntityLink type="ip" value={ev.src_ip} /> : <span className="muted">—</span>}
                          </td>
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
                              <div className="expanded-panel log-split-inspect">
                                <div className="stack-md">
                                  <div className="panel-head" style={{ marginBottom: 0 }}>
                                    <span className="muted small-meta" style={{ fontWeight: 700, letterSpacing: '0.05em' }}>
                                      NORMALIZED FIELDS
                                    </span>
                                    <span className="muted mono small-meta">Schema v1.0</span>
                                  </div>
                                  <div className="norm-fields-grid">
                                    <div>
                                      <div className="muted mono small-meta">event.id</div>
                                      <div className="mono">{ev.event_id}</div>
                                    </div>
                                    <div>
                                      <div className="muted mono small-meta">device.hostname</div>
                                      <div className="mono">{ev.device.hostname || ev.device.id}</div>
                                    </div>
                                    <div>
                                      <div className="muted mono small-meta">device.os</div>
                                      <div className="mono">{ev.device.os}</div>
                                    </div>
                                    <div>
                                      <div className="muted mono small-meta">category / action</div>
                                      <div className="mono">{ev.category} / {ev.action}</div>
                                    </div>
                                    <div>
                                      <div className="muted mono small-meta">severity.rationale</div>
                                      <div>{explainSeverity(ev)}</div>
                                    </div>
                                    <div>
                                      <div className="muted mono small-meta">ingest_time</div>
                                      <div className="mono"><Timestamp value={ev.ingest_time} /></div>
                                    </div>
                                    {ev.target_user ? (
                                      <div>
                                        <div className="muted mono small-meta">target_user</div>
                                        <div><EntityLink type="user" value={ev.target_user} /></div>
                                      </div>
                                    ) : null}
                                    {ev.object_name ? (
                                      <div>
                                        <div className="muted mono small-meta">object_name</div>
                                        <div className="mono">{ev.object_name}</div>
                                      </div>
                                    ) : null}
                                    {ev.rule_ids.length > 0 ? (
                                      <div>
                                        <div className="muted mono small-meta">rule_ids</div>
                                        <div className="mono">{ev.rule_ids.join(', ')}</div>
                                      </div>
                                    ) : null}
                                  </div>

                                  {ev.process?.command_line ? (
                                    <div className="stack-xs">
                                      <div className="badge-row">
                                        <span className="muted mono small-meta">process.command_line</span>
                                        <EntityLink
                                          type="process"
                                          value={ev.process.command_line}
                                          label="Investigate process"
                                        />
                                      </div>
                                      <pre className="mono-raw">{ev.process.command_line}</pre>
                                    </div>
                                  ) : null}
                                </div>

                                <div className="stack-xs">
                                  <span className="muted small-meta" style={{ fontWeight: 700, letterSpacing: '0.05em' }}>
                                    RAW LOG PAYLOAD
                                  </span>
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

            {nextCursor && !dslMode ? (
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
