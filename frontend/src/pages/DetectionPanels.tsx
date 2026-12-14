import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink, normalizeEntityType } from '../components/EntityLink';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  BaselineAnomalyItem,
  BaselineEvaluateResponse,
  BaselineRecord,
  MitreCoverageResponse,
  MitreTechniqueCell,
  RuleExclusion,
  RuleRecord,
  RuleReplaySummary,
  RuleStatus,
  Severity,
} from '../types';
import { triggerBlobDownload } from '../utils/format';

const SAMPLE_SIGMA_YAML = `title: Suspicious Encoded PowerShell Execution
id: sigma-ps-encoded-001
status: test
level: high
logsource:
  product: windows
  category: process_creation
tags:
  - attack.execution
  - attack.t1059.001
detection:
  selection:
    CommandLine|contains:
      - "-EncodedCommand"
      - "-enc "
  condition: selection`;

export function SigmaImporterPanel({
  canMutate,
  onImported,
}: {
  canMutate: boolean;
  onImported: () => void;
}) {
  const [yamlText, setYamlText] = useState(SAMPLE_SIGMA_YAML);
  const [file, setFile] = useState<File | null>(null);
  const [targetStatus, setTargetStatus] = useState<RuleStatus>('active');
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResult, setImportResult] = useState<{
    imported_count: number;
    unsupported_count: number;
    imported: RuleRecord[];
    unsupported: Array<{ title: string; id: string | null; source: string; reason: string }>;
    rules_version: number;
  } | null>(null);

  const [bulkProduct, setBulkProduct] = useState('');
  const [bulkService, setBulkService] = useState('');
  const [bulkCategory, setBulkCategory] = useState('');
  const [bulkTag, setBulkTag] = useState('');
  const [bulkStatus, setBulkStatus] = useState<RuleStatus>('active');
  const [bulkRunning, setBulkRunning] = useState(false);
  const [bulkMessage, setBulkMessage] = useState<string | null>(null);

  async function handleImport(e: FormEvent) {
    e.preventDefault();
    setImportError(null);
    setImportResult(null);
    setImporting(true);
    try {
      const res = file
        ? await api.importSigmaFile(file, targetStatus)
        : await api.importSigmaYaml(yamlText, targetStatus);
      setImportResult(res);
      onImported();
    } catch (err) {
      setImportError(err instanceof ApiError ? err.message : 'Sigma import failed.');
    } finally {
      setImporting(false);
    }
  }

  async function handleBulkEnable(e: FormEvent) {
    e.preventDefault();
    setBulkRunning(true);
    setBulkMessage(null);
    setImportError(null);
    const logsource: Record<string, string> = {};
    if (bulkProduct.trim()) logsource.product = bulkProduct.trim();
    if (bulkService.trim()) logsource.service = bulkService.trim();
    if (bulkCategory.trim()) logsource.category = bulkCategory.trim();
    try {
      const res = await api.bulkEnableSigma({
        ...(Object.keys(logsource).length > 0 ? { logsource } : {}),
        ...(bulkTag.trim() ? { tag: bulkTag.trim() } : {}),
        status: bulkStatus,
      });
      setBulkMessage(
        `Updated ${res.updated_count} rule(s) to '${res.status}'${
          res.rule_ids.length > 0 ? `: ${res.rule_ids.join(', ')}` : '.'
        }`,
      );
      onImported();
    } catch (err) {
      setImportError(err instanceof ApiError ? err.message : 'Bulk status update failed.');
    } finally {
      setBulkRunning(false);
    }
  }

  return (
    <div className="stack-lg">
      {!canMutate ? (
        <div className="panel muted">Read-only role: Sigma rule imports require analyst or admin permissions.</div>
      ) : null}

      <div className="grid-2">
        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Import Sigma YAML / .zip</h2>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => {
                setFile(null);
                setYamlText(SAMPLE_SIGMA_YAML);
              }}
            >
              Load Sample
            </button>
          </div>
          <form onSubmit={handleImport} className="stack-md">
            <div className="field">
              <label htmlFor="sigma-file">Upload .yml / .yaml / .zip bundle (optional)</label>
              <input
                id="sigma-file"
                type="file"
                accept=".yml,.yaml,.zip"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
              {file ? (
                <div className="row-actions">
                  <span className="muted small-meta">Selected: {file.name}</span>
                  <button
                    type="button"
                    className="link-btn small-meta"
                    onClick={() => setFile(null)}
                  >
                    Clear file
                  </button>
                </div>
              ) : null}
            </div>

            <div className="field">
              <label htmlFor="sigma-yaml">Or paste Sigma YAML (single or multi-doc ---)</label>
              <textarea
                id="sigma-yaml"
                rows={10}
                className="mono"
                disabled={Boolean(file)}
                value={yamlText}
                onChange={(e) => setYamlText(e.target.value)}
                placeholder="Paste Sigma YAML rule(s)..."
              />
            </div>

            <div className="grid-2">
              <div className="field">
                <label htmlFor="sigma-status">Imported rule status</label>
                <select
                  id="sigma-status"
                  value={targetStatus}
                  onChange={(e) => setTargetStatus(e.target.value as RuleStatus)}
                >
                  <option value="active">Active</option>
                  <option value="testing">Testing (silent)</option>
                  <option value="draft">Draft</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
              <div className="field checkbox-field">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={!canMutate || importing || (!file && !yamlText.trim())}
                >
                  {importing ? 'Importing...' : 'Import Sigma Rules'}
                </button>
              </div>
            </div>
          </form>
        </section>

        <section className="panel stack-md">
          <h2>Bulk Enable / Switch Status</h2>
          <p className="muted small-meta">
            Enable or stage imported Sigma/custom rules matching a logsource or ATT&amp;CK tag.
          </p>
          <form onSubmit={handleBulkEnable} className="stack-md">
            <div className="grid-2">
              <div className="field">
                <label htmlFor="bulk-product">Logsource product</label>
                <input
                  id="bulk-product"
                  value={bulkProduct}
                  onChange={(e) => setBulkProduct(e.target.value)}
                  placeholder="windows or linux"
                />
              </div>
              <div className="field">
                <label htmlFor="bulk-service">Logsource service</label>
                <input
                  id="bulk-service"
                  value={bulkService}
                  onChange={(e) => setBulkService(e.target.value)}
                  placeholder="security, auditd, sshd"
                />
              </div>
            </div>
            <div className="grid-2">
              <div className="field">
                <label htmlFor="bulk-category">Logsource category</label>
                <input
                  id="bulk-category"
                  value={bulkCategory}
                  onChange={(e) => setBulkCategory(e.target.value)}
                  placeholder="process_creation"
                />
              </div>
              <div className="field">
                <label htmlFor="bulk-tag">Tag / ATT&amp;CK ID</label>
                <input
                  id="bulk-tag"
                  value={bulkTag}
                  onChange={(e) => setBulkTag(e.target.value)}
                  placeholder="attack.t1110"
                />
              </div>
            </div>
            <div className="grid-2">
              <div className="field">
                <label htmlFor="bulk-status">Target status</label>
                <select
                  id="bulk-status"
                  value={bulkStatus}
                  onChange={(e) => setBulkStatus(e.target.value as RuleStatus)}
                >
                  <option value="active">Active</option>
                  <option value="testing">Testing</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
              <div className="field checkbox-field">
                <button
                  type="submit"
                  className="btn btn-secondary"
                  disabled={!canMutate || bulkRunning}
                >
                  {bulkRunning ? 'Updating...' : 'Apply Bulk Status'}
                </button>
              </div>
            </div>
            {bulkMessage ? <div className="token-box">{bulkMessage}</div> : null}
          </form>
        </section>
      </div>

      {importError ? (
        <div className="form-error" role="alert">
          {importError}
        </div>
      ) : null}

      {importResult ? (
        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Import Summary (Rules v{importResult.rules_version})</h2>
            <div className="badge-row">
              <span className="status-pill status-online">Imported: {importResult.imported_count}</span>
              <span className={`status-pill ${importResult.unsupported_count > 0 ? 'status-delayed' : ''}`}>
                Unsupported: {importResult.unsupported_count}
              </span>
            </div>
          </div>

          {importResult.imported.length > 0 ? (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>ATT&amp;CK</th>
                    <th>Mapped Condition</th>
                  </tr>
                </thead>
                <tbody>
                  {importResult.imported.map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.id}</td>
                      <td>{r.title}</td>
                      <td>
                        <SeverityBadge severity={r.severity} />
                      </td>
                      <td>
                        <span className="status-pill">{r.status}</span>
                      </td>
                      <td className="mono">{r.attack.join(', ') || '—'}</td>
                      <td>
                        <code className="small-meta">{r.condition}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}

          {importResult.unsupported.length > 0 ? (
            <div className="stack-xs">
              <h3>Unsupported Rules (Not Silently Dropped)</h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Title</th>
                      <th>ID</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {importResult.unsupported.map((u, idx) => (
                      <tr key={`${u.source}-${idx}`}>
                        <td className="mono">{u.source}</td>
                        <td>{u.title}</td>
                        <td className="mono">{u.id ?? '—'}</td>
                        <td className="sev-text-high">{u.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

export function MitreHeatmapPanel({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<MitreCoverageResponse | null>(null);
  const [selectedSources, setSelectedSources] = useState<string[]>([]);
  const [recentHours, setRecentHours] = useState(24);
  const [selectedCell, setSelectedCell] = useState<MitreTechniqueCell | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadCoverage = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getMitreCoverage({
        sources: selectedSources,
        recent_hours: recentHours,
      });
      setData(res);
      setSelectedCell((prev) => (prev ? res.cells[prev.technique_id] ?? null : null));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load MITRE coverage.');
    } finally {
      setLoading(false);
    }
  }, [selectedSources, recentHours]);

  useEffect(() => {
    loadCoverage();
  }, [loadCoverage, refreshTick]);

  function toggleSource(src: string) {
    setSelectedSources((prev) =>
      prev.includes(src) ? prev.filter((s) => s !== src) : [...prev, src],
    );
  }

  function handleExportJson() {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    triggerBlobDownload(blob, 'mitre-attack-coverage.json');
  }

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>MITRE ATT&amp;CK Coverage Heatmap</h2>
            <p className="muted small-meta">
              Tactics × techniques matrix colored by enabled rule count. Gray cells are coverage blind spots.
            </p>
          </div>
          <div className="row-actions">
            <select
              aria-label="Recent hits window"
              value={recentHours}
              onChange={(e) => setRecentHours(Number(e.target.value))}
            >
              <option value={24}>Hits: 24h</option>
              <option value={168}>Hits: 7d</option>
              <option value={720}>Hits: 30d</option>
            </select>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={!data}
              onClick={handleExportJson}
            >
              Export JSON
            </button>
          </div>
        </div>

        {data ? (
          <>
            <div className="health-summary-row">
              <div className="health-stat">
                <span className="muted small-meta">Coverage</span>
                <strong>{data.summary.coverage_pct}%</strong>
              </div>
              <div className="health-stat">
                <span className="muted small-meta">Covered Techniques</span>
                <strong>{data.summary.covered_techniques}</strong>
              </div>
              <div className="health-stat">
                <span className="muted small-meta">Blind Spots</span>
                <strong>{data.summary.blind_spots}</strong>
              </div>
              <div className="health-stat">
                <span className="muted small-meta">Total Cataloged</span>
                <strong>{data.summary.total_techniques}</strong>
              </div>
            </div>

            <div className="badge-row">
              <span className="muted small-meta">Data source filter:</span>
              {data.available_sources.length === 0 ? (
                <span className="muted small-meta">No active log sources ingested yet</span>
              ) : (
                data.available_sources.map((src) => {
                  const active = selectedSources.includes(src);
                  return (
                    <button
                      key={src}
                      type="button"
                      className={`chip-btn mono small-meta ${active ? 'seg-btn-active' : ''}`}
                      aria-pressed={active}
                      onClick={() => toggleSource(src)}
                    >
                      {src}
                    </button>
                  );
                })
              )}
              {selectedSources.length > 0 ? (
                <button
                  type="button"
                  className="link-btn small-meta"
                  onClick={() => setSelectedSources([])}
                >
                  Clear filter
                </button>
              ) : null}
            </div>
          </>
        ) : null}
      </section>

      {loading && !data ? (
        <SkeletonRows rows={6} />
      ) : error ? (
        <ErrorState message={error} onRetry={loadCoverage} />
      ) : data ? (
        <>
          <section className="panel">
            <div className="mitre-matrix">
              {data.tactics.map((tactic) => (
                <div key={tactic.id} className="mitre-tactic-col">
                  <div className="mitre-tactic-head">
                    <span className="mono small-meta muted">{tactic.id}</span>
                    <strong>{tactic.name}</strong>
                  </div>
                  <div className="mitre-tech-list">
                    {tactic.techniques.map((tech) => {
                      const heat =
                        tech.enabled_rule_count === 0
                          ? 'heat-0'
                          : tech.enabled_rule_count === 1
                            ? 'heat-1'
                            : 'heat-2';
                      const isSelected = selectedCell?.technique_id === tech.technique_id;
                      return (
                        <button
                          key={tech.technique_id}
                          type="button"
                          className={`mitre-cell ${heat} ${isSelected ? 'mitre-cell-selected' : ''}`}
                          onClick={() => setSelectedCell(tech)}
                        >
                          <div className="mitre-cell-top">
                            <span className="mono">{tech.technique_id}</span>
                            <span>{tech.enabled_rule_count}r</span>
                          </div>
                          <div className="mitre-cell-name">{tech.name}</div>
                          {tech.recent_hits > 0 ? (
                            <div className="mitre-cell-hits">{tech.recent_hits} hit(s)</div>
                          ) : null}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {selectedCell ? (
            <section className="panel stack-md">
              <div className="panel-head" style={{ marginBottom: 0 }}>
                <div>
                  <h2>
                    {selectedCell.technique_id} — {selectedCell.name}
                  </h2>
                  <p className="muted small-meta">
                    Tactic: {selectedCell.tactic} · Enabled rules: {selectedCell.enabled_rule_count} ·
                    Recent hits: {selectedCell.recent_hits}
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setSelectedCell(null)}
                >
                  Close
                </button>
              </div>
              {selectedCell.rules.length === 0 ? (
                <EmptyState
                  title="Blind spot — no enabled rules cover this technique"
                  description="Import a Sigma rule or create a custom rule tagged with this ATT&CK technique ID."
                />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Rule ID</th>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Data Sources</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedCell.rules.map((r) => (
                        <tr key={r.id}>
                          <td className="mono">{r.id}</td>
                          <td>{r.title}</td>
                          <td>
                            <SeverityBadge severity={r.severity} />
                          </td>
                          <td>
                            <span className="status-pill">{r.status}</span>
                          </td>
                          <td className="mono">{r.data_source.join(', ') || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

export function RuleReplayPanel({
  rules,
  initialRuleId,
  canMutate,
  onRuleUpdated,
}: {
  rules: RuleRecord[];
  initialRuleId: string | null;
  canMutate: boolean;
  onRuleUpdated: () => void;
}) {
  const [mode, setMode] = useState<'existing' | 'draft'>('existing');
  const [selectedRuleId, setSelectedRuleId] = useState(initialRuleId || rules[0]?.id || '');
  const [days, setDays] = useState(7);

  const [draftTitle, setDraftTitle] = useState('Draft Replay Rule');
  const [draftSeverity, setDraftSeverity] = useState<Severity>('medium');
  const [draftCondition, setDraftCondition] = useState('action = "logon_failed"');
  const [draftThreshold, setDraftThreshold] = useState(1);

  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<RuleReplaySummary | null>(null);
  const [exclMessage, setExclMessage] = useState<string | null>(null);

  const [exclField, setExclField] = useState('user');
  const [exclOp, setExclOp] = useState<RuleExclusion['op']>('equals');
  const [exclValue, setExclValue] = useState('');

  useEffect(() => {
    if (initialRuleId) {
      setMode('existing');
      setSelectedRuleId(initialRuleId);
    } else if (!selectedRuleId && rules.length > 0) {
      setSelectedRuleId(rules[0].id);
    }
  }, [initialRuleId, rules, selectedRuleId]);

  const activeRule = rules.find((r) => r.id === selectedRuleId) ?? null;

  async function handleRunReplay(e: FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setExclMessage(null);
    try {
      const res =
        mode === 'existing'
          ? await api.replayHistoricalRule({ rule_id: selectedRuleId, days, sample_limit: 25 })
          : await api.replayHistoricalRule({
              rule: {
                title: draftTitle.trim() || 'Draft Replay Rule',
                severity: draftSeverity,
                status: 'draft',
                condition: draftCondition.trim(),
                threshold: draftThreshold,
                group_by: ['device'],
              },
              days,
              sample_limit: 25,
            });
      setSummary(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Historical replay failed.');
    } finally {
      setRunning(false);
    }
  }

  async function handleAddExclusion(field: string, value: string, op: RuleExclusion['op'] = 'equals') {
    if (!selectedRuleId || mode !== 'existing') return;
    setError(null);
    setExclMessage(null);
    try {
      await api.addRuleExclusion(selectedRuleId, { field, value, op });
      setExclMessage(`Added exclusion (${field} ${op} "${value}") to rule ${selectedRuleId}.`);
      setExclValue('');
      onRuleUpdated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add rule exclusion.');
    }
  }

  const maxDayCount = summary
    ? Math.max(1, ...summary.hits_per_day.map((d) => d.count))
    : 1;

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>Historical Rule Replay &amp; Tuning</h2>
            <p className="muted small-meta">
              Test existing or draft rules against historical ingested events before enabling them.
            </p>
          </div>
          <div className="segmented" role="group" aria-label="Replay target mode">
            <button
              type="button"
              className={`seg-btn ${mode === 'existing' ? 'seg-btn-active' : ''}`}
              onClick={() => setMode('existing')}
            >
              Saved Rule
            </button>
            <button
              type="button"
              className={`seg-btn ${mode === 'draft' ? 'seg-btn-active' : ''}`}
              onClick={() => setMode('draft')}
            >
              Draft Condition
            </button>
          </div>
        </div>

        <form onSubmit={handleRunReplay} className="stack-md">
          {mode === 'existing' ? (
            <div className="grid-2">
              <div className="field">
                <label htmlFor="replay-rule-select">Select rule</label>
                <select
                  id="replay-rule-select"
                  value={selectedRuleId}
                  onChange={(e) => setSelectedRuleId(e.target.value)}
                >
                  {rules.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.id} — {r.title} ({r.status})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="replay-days">Lookback window</label>
                <select
                  id="replay-days"
                  value={days}
                  onChange={(e) => setDays(Number(e.target.value))}
                >
                  <option value={1}>Last 1 day</option>
                  <option value={7}>Last 7 days</option>
                  <option value={14}>Last 14 days</option>
                  <option value={30}>Last 30 days</option>
                </select>
              </div>
            </div>
          ) : (
            <div className="stack-md">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="replay-draft-title">Draft Title</label>
                  <input
                    id="replay-draft-title"
                    value={draftTitle}
                    onChange={(e) => setDraftTitle(e.target.value)}
                  />
                </div>
                <div className="grid-2">
                  <div className="field">
                    <label htmlFor="replay-draft-sev">Severity</label>
                    <select
                      id="replay-draft-sev"
                      value={draftSeverity}
                      onChange={(e) => setDraftSeverity(e.target.value as Severity)}
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="replay-draft-days">Days</label>
                    <input
                      id="replay-draft-days"
                      type="number"
                      min={1}
                      max={90}
                      value={days}
                      onChange={(e) => setDays(Math.max(1, Number(e.target.value) || 7))}
                    />
                  </div>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="replay-draft-cond">Condition DSL</label>
                  <input
                    id="replay-draft-cond"
                    className="mono"
                    value={draftCondition}
                    onChange={(e) => setDraftCondition(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="replay-draft-thresh">Threshold</label>
                  <input
                    id="replay-draft-thresh"
                    type="number"
                    min={1}
                    value={draftThreshold}
                    onChange={(e) => setDraftThreshold(Math.max(1, Number(e.target.value) || 1))}
                  />
                </div>
              </div>
            </div>
          )}

          <div className="row-actions">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!canMutate || running || (mode === 'existing' && !selectedRuleId)}
            >
              {running ? 'Scanning history...' : 'Run Historical Replay'}
            </button>
          </div>
        </form>

        {mode === 'existing' && activeRule && canMutate ? (
          <div className="token-box stack-xs">
            <div className="token-header">
              <strong>
                Active Exclusions ({activeRule.exclusions?.length ?? 0})
              </strong>
            </div>
            {activeRule.exclusions && activeRule.exclusions.length > 0 ? (
              <div className="badge-row">
                {activeRule.exclusions.map((ex, i) => (
                  <span key={`${ex.field}-${ex.value}-${i}`} className="tag-pill mono">
                    {ex.field} {ex.op} &quot;{ex.value}&quot;
                  </span>
                ))}
              </div>
            ) : (
              <span className="muted small-meta">No exclusions configured on this rule yet.</span>
            )}
            <div className="dsl-filter-row">
              <select value={exclField} onChange={(e) => setExclField(e.target.value)}>
                <option value="user">user</option>
                <option value="target_user">target_user</option>
                <option value="device.hostname">device.hostname</option>
                <option value="src_ip">src_ip</option>
                <option value="process.command_line">process.command_line</option>
              </select>
              <select
                value={exclOp}
                onChange={(e) => setExclOp(e.target.value as RuleExclusion['op'])}
              >
                <option value="equals">equals</option>
                <option value="contains">contains</option>
                <option value="startswith">startswith</option>
                <option value="endswith">endswith</option>
              </select>
              <input
                value={exclValue}
                onChange={(e) => setExclValue(e.target.value)}
                placeholder="Value to exclude..."
              />
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={!exclValue.trim()}
                onClick={() => handleAddExclusion(exclField, exclValue.trim(), exclOp)}
              >
                Add Exclusion
              </button>
            </div>
          </div>
        ) : null}

        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}
        {exclMessage ? <div className="token-box">{exclMessage}</div> : null}
      </section>

      {summary ? (
        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>
              Replay Results: {summary.rule_id} — {summary.rule_title}
            </h2>
            <span className="muted small-meta">
              {summary.events_scanned.toLocaleString()} event(s) scanned
            </span>
          </div>

          <div className="health-summary-row">
            <div className="health-stat">
              <span className="muted small-meta">Total Hits</span>
              <strong>{summary.hit_count}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Alerts Generated</span>
              <strong>{summary.alert_count}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Estimated Alerts / Day</span>
              <strong>{summary.estimated_alerts_per_day}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Span (Days)</span>
              <strong>{summary.days}</strong>
            </div>
          </div>

          <div className="stack-xs">
            <h3>Hits per Day</h3>
            <div className="mini-bar-chart">
              {summary.hits_per_day.map((d) => (
                <div key={d.date} className="mini-bar-col" title={`${d.date}: ${d.count} hits`}>
                  <div className="mini-bar-track">
                    <div
                      className="mini-bar-fill"
                      style={{ height: `${Math.round((d.count / maxDayCount) * 100)}%` }}
                    />
                  </div>
                  <span className="mono small-meta muted">{d.date.slice(5)}</span>
                  <span className="mono small-meta">{d.count}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="stack-xs">
            <h3>Top Triggering Entities</h3>
            {summary.top_entities.length === 0 ? (
              <p className="muted small-meta">No entity hits in this window.</p>
            ) : (
              <div className="badge-row">
                {summary.top_entities.map((ent) => {
                  const field =
                    ent.entity_type === 'host'
                      ? 'device.hostname'
                      : ent.entity_type === 'ip'
                        ? 'src_ip'
                        : 'user';
                  return (
                    <span key={`${ent.entity_type}:${ent.entity}`} className="tag-pill row-actions">
                      <EntityLink
                        type={normalizeEntityType(ent.entity_type)}
                        value={ent.entity}
                      />
                      <span className="mono small-meta">×{ent.count}</span>
                      {canMutate && mode === 'existing' ? (
                        <button
                          type="button"
                          className="link-btn small-meta"
                          onClick={() => handleAddExclusion(field, ent.entity)}
                        >
                          Exclude
                        </button>
                      ) : null}
                    </span>
                  );
                })}
              </div>
            )}
          </div>

          <div className="stack-xs">
            <h3>Sample Matching Events ({summary.sample_events.length})</h3>
            {summary.sample_events.length === 0 ? (
              <p className="muted small-meta">No sample events matched.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Host</th>
                      <th>User</th>
                      <th>Source IP</th>
                      <th>Message</th>
                      {canMutate && mode === 'existing' ? <th>One-Click Tune</th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {summary.sample_events.map((ev) => (
                      <tr key={ev.event_id}>
                        <td>
                          <Timestamp value={ev.event_time} />
                        </td>
                        <td>
                          <EntityLink type="host" value={ev.device_hostname} />
                        </td>
                        <td>{ev.user ? <EntityLink type="user" value={ev.user} /> : '—'}</td>
                        <td>{ev.src_ip ? <EntityLink type="ip" value={ev.src_ip} /> : '—'}</td>
                        <td className="msg-cell">{ev.message}</td>
                        {canMutate && mode === 'existing' ? (
                          <td>
                            <div className="row-actions wrap">
                              {ev.user ? (
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-xs"
                                  onClick={() => handleAddExclusion('user', ev.user!)}
                                >
                                  -user
                                </button>
                              ) : null}
                              {ev.src_ip ? (
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-xs"
                                  onClick={() => handleAddExclusion('src_ip', ev.src_ip!)}
                                >
                                  -ip
                                </button>
                              ) : null}
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() =>
                                  handleAddExclusion('device.hostname', ev.device_hostname)
                                }
                              >
                                -host
                              </button>
                            </div>
                          </td>
                        ) : null}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      ) : null}
    </div>
  );
}

export function BaselinesPanel({
  canMutate,
  refreshTick,
}: {
  canMutate: boolean;
  refreshTick: number;
}) {
  const [baselines, setBaselines] = useState<BaselineRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [entityFilter, setEntityFilter] = useState('');
  const [metricFilter, setMetricFilter] = useState('');
  const [learningDays, setLearningDays] = useState(14);
  const [evalDays, setEvalDays] = useState(30);
  const [sensitivity, setSensitivity] = useState(1.0);
  const [tzLabel, setTzLabel] = useState('IST');
  const [evaluating, setEvaluating] = useState(false);
  const [evalResult, setEvalResult] = useState<BaselineEvaluateResponse | null>(null);

  const [expectedTarget, setExpectedTarget] = useState<BaselineRecord | null>(null);
  const [expectedValue, setExpectedValue] = useState('');
  const [expectedMsg, setExpectedMsg] = useState<string | null>(null);

  const loadBaselines = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getBaselines({
        entity_type: entityFilter || undefined,
        metric: metricFilter || undefined,
        learning_days: learningDays,
      });
      setBaselines(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load baselines.');
    } finally {
      setLoading(false);
    }
  }, [entityFilter, metricFilter, learningDays]);

  useEffect(() => {
    loadBaselines();
  }, [loadBaselines, refreshTick]);

  async function handleEvaluate() {
    setEvaluating(true);
    setError(null);
    setExpectedMsg(null);
    try {
      const res = await api.evaluateBaselines({
        days: evalDays,
        learning_days: learningDays,
        sensitivity,
        tz_offset_minutes: tzLabel === 'IST' ? 330 : 0,
        tz_label: tzLabel,
      });
      setEvalResult(res);
      await loadBaselines();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Baseline evaluation failed.');
    } finally {
      setEvaluating(false);
    }
  }

  async function handleMarkExpected(
    entityType: string,
    entityId: string,
    metric: string,
    value: string | number,
  ) {
    setError(null);
    setExpectedMsg(null);
    try {
      await api.markBaselineExpected({
        entity_type: entityType,
        entity_id: entityId,
        metric,
        value,
        learning_days: learningDays,
      });
      setExpectedMsg(`Marked '${value}' as expected for ${entityType}:${entityId} (${metric}).`);
      setExpectedTarget(null);
      setExpectedValue('');
      await loadBaselines();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update baseline.');
    }
  }

  function formatStatsSummary(b: BaselineRecord): string {
    const s = b.stats || {};
    if (b.metric === 'login_hours') {
      const hrs = Object.keys((s.hour_counts as Record<string, unknown>) || {});
      return hrs.length > 0 ? `Hours: ${hrs.join(', ')}` : 'Learning hours';
    }
    if (b.metric === 'source_countries') {
      const cs = Object.keys((s.countries as Record<string, unknown>) || {});
      return cs.length > 0 ? `Countries: ${cs.join(', ')}` : 'Learning countries';
    }
    if (b.metric === 'hosts_accessed') {
      const hs = Object.keys((s.hosts as Record<string, unknown>) || {});
      return `${hs.length} host(s): ${hs.slice(0, 4).join(', ')}`;
    }
    if (b.metric === 'rare_processes') {
      const ps = Object.keys((s.processes as Record<string, unknown>) || {});
      return `${ps.length} process(es): ${ps.slice(0, 5).join(', ')}`;
    }
    if (b.metric === 'event_volume') {
      return `mean=${String(s.mean ?? 0)}/d · ewma=${String(s.ewma ?? 0)}/d`;
    }
    return JSON.stringify(s);
  }

  function anomalyActionValue(a: BaselineAnomalyItem): string | number {
    if (a.metric === 'login_hours' && typeof a.observed === 'string') {
      const m = /^(\d{1,2})/.exec(a.observed);
      return m ? Number(m[1]) : a.observed;
    }
    return typeof a.observed === 'number' || typeof a.observed === 'string'
      ? a.observed
      : String(a.observed);
  }

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>Entity Baselines &amp; Behavioral Anomalies</h2>
            <p className="muted small-meta">
              14-day per-entity learning window for login hours, source countries, hosts, volume, and rare processes.
            </p>
          </div>
          {canMutate ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={evaluating}
              onClick={handleEvaluate}
            >
              {evaluating ? 'Evaluating...' : 'Evaluate Baselines'}
            </button>
          ) : null}
        </div>

        <div className="filter-grid">
          <div className="field">
            <label htmlFor="bl-etype">Entity Type</label>
            <select
              id="bl-etype"
              value={entityFilter}
              onChange={(e) => setEntityFilter(e.target.value)}
            >
              <option value="">All</option>
              <option value="user">User</option>
              <option value="device">Device</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="bl-metric">Metric</label>
            <select
              id="bl-metric"
              value={metricFilter}
              onChange={(e) => setMetricFilter(e.target.value)}
            >
              <option value="">All Metrics</option>
              <option value="login_hours">login_hours</option>
              <option value="source_countries">source_countries</option>
              <option value="hosts_accessed">hosts_accessed</option>
              <option value="event_volume">event_volume</option>
              <option value="rare_processes">rare_processes</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="bl-sens">Sensitivity ({sensitivity.toFixed(1)}×)</label>
            <input
              id="bl-sens"
              type="range"
              min={0.2}
              max={5.0}
              step={0.2}
              value={sensitivity}
              onChange={(e) => setSensitivity(Number(e.target.value))}
            />
          </div>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="bl-days">Eval Days</label>
              <input
                id="bl-days"
                type="number"
                min={1}
                max={365}
                value={evalDays}
                onChange={(e) => setEvalDays(Math.max(1, Number(e.target.value) || 30))}
              />
            </div>
            <div className="field">
              <label htmlFor="bl-tz">TZ</label>
              <select
                id="bl-tz"
                value={tzLabel}
                onChange={(e) => setTzLabel(e.target.value)}
              >
                <option value="IST">IST</option>
                <option value="UTC">UTC</option>
              </select>
            </div>
          </div>
        </div>

        <div className="row-actions">
          <label htmlFor="bl-learning" className="muted small-meta">
            Learning period (days):
          </label>
          <input
            id="bl-learning"
            type="number"
            min={1}
            max={90}
            style={{ width: 90 }}
            value={learningDays}
            onChange={(e) => setLearningDays(Math.max(1, Number(e.target.value) || 14))}
          />
        </div>

        {expectedMsg ? <div className="token-box">{expectedMsg}</div> : null}
        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}
      </section>

      {evalResult ? (
        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>
              Latest Evaluation ({evalResult.anomaly_count} anomaly/anomalies across{' '}
              {evalResult.evaluated_events} events)
            </h2>
            <Timestamp value={evalResult.evaluated_at} />
          </div>
          {evalResult.anomalies.length === 0 ? (
            <p className="muted small-meta">
              No anomalies triggered. Entities still in the {learningDays}-day learning window build baseline maturity first.
            </p>
          ) : (
            <div className="stack-xs">
              {evalResult.anomalies.map((anom) => (
                <div key={anom.alert_id} className="event-card">
                  <div className="event-card-head">
                    <span className="mono">{anom.rule_id}</span>
                    <span className="tag-pill mono">{anom.metric}</span>
                    <EntityLink
                      type={normalizeEntityType(anom.entity_type)}
                      value={anom.entity_id}
                    />
                    {canMutate ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        style={{ marginLeft: 'auto' }}
                        onClick={() =>
                          handleMarkExpected(
                            anom.entity_type,
                            anom.entity_id,
                            anom.metric,
                            anomalyActionValue(anom),
                          )
                        }
                      >
                        Mark Expected
                      </button>
                    ) : null}
                  </div>
                  <div>{anom.why}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : null}

      <section className="panel">
        {loading && baselines.length === 0 ? (
          <SkeletonRows rows={5} />
        ) : baselines.length === 0 ? (
          <EmptyState
            title="No baselines computed yet"
            description="Ingest events and click Evaluate Baselines to build 14-day entity profiles."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Metric</th>
                  <th>14-Day Maturity</th>
                  <th>Baseline Profile</th>
                  <th>Updated</th>
                  {canMutate ? <th>Actions</th> : null}
                </tr>
              </thead>
              <tbody>
                {baselines.map((b) => (
                  <tr key={`${b.tenant_id}:${b.entity_type}:${b.entity_id}:${b.metric}:${b.window}`}>
                    <td>
                      <EntityLink type={normalizeEntityType(b.entity_type)} value={b.entity_id} />
                    </td>
                    <td className="mono">{b.metric}</td>
                    <td style={{ minWidth: 180 }}>
                      <div className="stack-xs">
                        <div className="row-actions">
                          <span
                            className={`status-pill ${b.is_mature ? 'status-online' : 'status-delayed'}`}
                          >
                            {b.is_mature ? 'Mature' : 'Learning'}
                          </span>
                          <span className="mono small-meta">
                            {b.maturity_days}/{b.learning_days}d ({b.maturity_pct}%)
                          </span>
                        </div>
                        <div className="progress-track" aria-label={`Maturity ${b.maturity_pct}%`}>
                          <div
                            className="progress-fill"
                            style={{ width: `${Math.min(100, b.maturity_pct)}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="msg-cell">{formatStatsSummary(b)}</td>
                    <td>
                      <Timestamp value={b.updated_at} />
                    </td>
                    {canMutate ? (
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => {
                            setExpectedTarget(b);
                            setExpectedValue('');
                          }}
                        >
                          Mark Expected
                        </button>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {expectedTarget ? (
        <div className="modal-backdrop" onClick={() => setExpectedTarget(null)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Mark baseline value as expected"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>
                Mark Expected — {expectedTarget.entity_type}:{expectedTarget.entity_id}
              </h2>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setExpectedTarget(null)}
                aria-label="Close modal"
              >
                ✕
              </button>
            </div>
            <form
              className="modal-body stack-md"
              onSubmit={(e) => {
                e.preventDefault();
                handleMarkExpected(
                  expectedTarget.entity_type,
                  expectedTarget.entity_id,
                  expectedTarget.metric,
                  expectedValue.trim(),
                );
              }}
            >
              <p className="muted small-meta">
                Metric: <strong className="mono">{expectedTarget.metric}</strong>. Enter an hour
                (e.g. 3), country code (e.g. IN), host, process name, or max daily volume.
              </p>
              <div className="field">
                <label htmlFor="expected-val-input">Expected Value</label>
                <input
                  id="expected-val-input"
                  required
                  value={expectedValue}
                  onChange={(e) => setExpectedValue(e.target.value)}
                  placeholder="e.g. 03 or SG or curl"
                />
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary" disabled={!expectedValue.trim()}>
                  Save Expected Behavior
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
