import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import type { RuleRecord, RuleStatus, RuleTestResponse, Severity, UserRole } from '../types';
import { canMutateAdmin, canMutateAnalyst } from '../utils/format';
import {
  BaselinesPanel,
  MitreHeatmapPanel,
  RuleReplayPanel,
  SigmaImporterPanel,
} from './DetectionPanels';

type DetectionTab = 'rules' | 'sigma' | 'mitre' | 'replay' | 'baselines';

const SAMPLE_EVENTS_JSON = JSON.stringify(
  [
    {
      event_id: 'sample-ev-001',
      schema_version: '1.0',
      event_time: new Date().toISOString(),
      ingest_time: new Date().toISOString(),
      device: { id: 'dev-0001', hostname: 'web-01', os: 'linux' },
      source: 'sshd',
      event_code: null,
      category: 'authentication',
      action: 'logon_failed',
      user: 'jdoe',
      src_ip: '10.0.0.15',
      severity: 'low',
      rule_ids: [],
      flags: [],
      message: 'Failed password for jdoe from 10.0.0.15',
      raw: 'Failed password for jdoe from 10.0.0.15 port 51522 ssh2',
    },
  ],
  null,
  2,
);

export function RulesPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [tab, setTab] = useState<DetectionTab>('rules');
  const [replayTargetRuleId, setReplayTargetRuleId] = useState<string | null>(null);
  const [items, setItems] = useState<RuleRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [editingRule, setEditingRule] = useState<RuleRecord | null>(null);
  const [creatingRule, setCreatingRule] = useState(false);

  const [formTitle, setFormTitle] = useState('');
  const [formSeverity, setFormSeverity] = useState<Severity>('medium');
  const [formStatus, setFormStatus] = useState<RuleStatus>('draft');
  const [formAttack, setFormAttack] = useState('');
  const [formSources, setFormSources] = useState('sshd');
  const [formCondition, setFormCondition] = useState('action == "logon_failed"');
  const [formThreshold, setFormThreshold] = useState(1);
  const [formWindow, setFormWindow] = useState('');
  const [formPlaybook, setFormPlaybook] = useState('');
  const [saving, setSaving] = useState(false);

  const [testingRule, setTestingRule] = useState<RuleRecord | null>(null);
  const [testEventsText, setTestEventsText] = useState(SAMPLE_EVENTS_JSON);
  const [testCrownJewel, setTestCrownJewel] = useState(false);
  const [testResult, setTestResult] = useState<RuleTestResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [runningTest, setRunningTest] = useState(false);

  const isAdmin = canMutateAdmin(userRole);
  const canTest = canMutateAnalyst(userRole);

  const loadRules = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getRules();
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load rules.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadRules();
  }, [loadRules, refreshTick]);

  function openCreateModal() {
    setEditingRule(null);
    setCreatingRule(true);
    setActionError(null);
    setFormTitle('');
    setFormSeverity('medium');
    setFormStatus('draft');
    setFormAttack('');
    setFormSources('sshd');
    setFormCondition('action == "logon_failed"');
    setFormThreshold(1);
    setFormWindow('');
    setFormPlaybook('');
  }

  function openEditModal(rule: RuleRecord) {
    setCreatingRule(false);
    setEditingRule(rule);
    setActionError(null);
    setFormTitle(rule.title);
    setFormSeverity(rule.severity);
    setFormStatus(rule.status);
    setFormAttack(rule.attack.join(', '));
    setFormSources(rule.data_source.join(', '));
    setFormCondition(rule.condition);
    setFormThreshold(rule.threshold);
    setFormWindow(rule.window_seconds ? String(rule.window_seconds) : '');
    setFormPlaybook(rule.playbook);
  }

  async function handleToggleStatus(rule: RuleRecord) {
    setActionError(null);
    const nextStatus: RuleStatus = rule.status === 'disabled' ? 'active' : 'disabled';
    try {
      await api.updateRule(rule.id, { status: nextStatus });
      await loadRules();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to update rule status.');
    }
  }

  async function handleSaveRule(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setActionError(null);
    const attackList = formAttack
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const sourceList = formSources
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const windowVal = formWindow.trim() ? Number.parseInt(formWindow.trim(), 10) : null;

    try {
      if (creatingRule) {
        await api.createRule({
          title: formTitle.trim(),
          status: formStatus,
          severity: formSeverity,
          attack: attackList,
          data_source: sourceList,
          condition: formCondition.trim(),
          group_by: ['device'],
          window_seconds: windowVal,
          threshold: formThreshold,
          false_positives: [],
          playbook: formPlaybook.trim(),
        });
      } else if (editingRule) {
        await api.updateRule(editingRule.id, {
          title: formTitle.trim(),
          status: formStatus,
          severity: formSeverity,
          attack: attackList,
          data_source: sourceList,
          ...(editingRule.builtin ? {} : { condition: formCondition.trim() }),
          window_seconds: windowVal,
          threshold: formThreshold,
          playbook: formPlaybook.trim(),
        });
      }
      setCreatingRule(false);
      setEditingRule(null);
      await loadRules();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to save rule.');
    } finally {
      setSaving(false);
    }
  }

  async function handleRunTest(e: FormEvent) {
    e.preventDefault();
    if (!testingRule) return;
    setTestError(null);
    setTestResult(null);
    let parsedEvents: unknown[];
    try {
      const parsed = JSON.parse(testEventsText);
      if (!Array.isArray(parsed) || parsed.length === 0) {
        setTestError('Provide a non-empty JSON array of NormalizedEvent objects.');
        return;
      }
      parsedEvents = parsed;
    } catch {
      setTestError('Invalid JSON format.');
      return;
    }

    setRunningTest(true);
    try {
      const res = await api.testRule({
        rule_id: testingRule.id,
        events: parsedEvents,
        is_crown_jewel: testCrownJewel,
      });
      setTestResult(res);
    } catch (err) {
      setTestError(err instanceof ApiError ? err.message : 'Rule replay failed.');
    } finally {
      setRunningTest(false);
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Detection &amp; Rules</h1>
          <p className="muted">
            Built-in MITRE ATT&amp;CK v19 rules (R001–R008), Sigma importer, coverage heatmap, historical replay, and baselines.
          </p>
        </div>
        <div className="row-actions wrap">
          <div className="segmented" role="tablist" aria-label="Detection views">
            {(
              [
                ['rules', 'Rules'],
                ['sigma', 'Sigma Importer'],
                ['mitre', 'ATT&CK Heatmap'],
                ['replay', 'Historical Replay'],
                ['baselines', 'Baselines'],
              ] as Array<[DetectionTab, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                className={`seg-btn ${tab === key ? 'seg-btn-active' : ''}`}
                onClick={() => setTab(key)}
              >
                {label}
              </button>
            ))}
          </div>
          {isAdmin && tab === 'rules' ? (
            <button type="button" className="btn btn-primary" onClick={openCreateModal}>
              New Custom Rule
            </button>
          ) : null}
        </div>
      </div>

      {tab === 'sigma' ? (
        <SigmaImporterPanel canMutate={canTest} onImported={loadRules} />
      ) : null}

      {tab === 'mitre' ? <MitreHeatmapPanel refreshTick={refreshTick} /> : null}

      {tab === 'replay' ? (
        <RuleReplayPanel
          rules={items}
          initialRuleId={replayTargetRuleId}
          canMutate={canTest}
          onRuleUpdated={loadRules}
        />
      ) : null}

      {tab === 'baselines' ? (
        <BaselinesPanel canMutate={canTest} refreshTick={refreshTick} />
      ) : null}

      {tab === 'rules' && actionError ? (
        <div className="form-error" role="alert">
          {actionError}
        </div>
      ) : null}

      {tab === 'rules' ? (
        <section className="panel">
          {loading && items.length === 0 ? (
            <SkeletonRows rows={6} />
          ) : error ? (
            <ErrorState message={error} onRetry={loadRules} />
          ) : items.length === 0 ? (
            <EmptyState
              title="No detection rules found"
              description="Create a custom detection rule or import Sigma rules to start alerting."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>ATT&amp;CK</th>
                    <th>Version</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((rule) => (
                    <tr key={rule.id}>
                      <td className="mono">
                        {rule.id}
                        {rule.builtin ? <div className="muted small-meta">built-in</div> : null}
                        {rule.exclusions && rule.exclusions.length > 0 ? (
                          <div className="muted small-meta">{rule.exclusions.length} excl.</div>
                        ) : null}
                      </td>
                      <td>
                        <div className="cell-title">{rule.title}</div>
                        {rule.condition ? (
                          <code className="muted small-meta">{rule.condition}</code>
                        ) : null}
                      </td>
                      <td>
                        <SeverityBadge severity={rule.severity} />
                      </td>
                      <td>
                        <span className={`status-pill rule-status-${rule.status}`}>{rule.status}</span>
                      </td>
                      <td className="mono">{rule.attack.join(', ') || '—'}</td>
                      <td className="mono">v{rule.version}</td>
                      <td>
                        <div className="row-actions">
                          {canTest ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => {
                                  setTestingRule(rule);
                                  setTestResult(null);
                                  setTestError(null);
                                }}
                              >
                                Test
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => {
                                  setReplayTargetRuleId(rule.id);
                                  setTab('replay');
                                }}
                              >
                                Replay
                              </button>
                            </>
                          ) : null}
                          {isAdmin ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => openEditModal(rule)}
                              >
                                Edit
                              </button>
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => handleToggleStatus(rule)}
                              >
                                {rule.status === 'disabled' ? 'Enable' : 'Disable'}
                              </button>
                            </>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {(creatingRule || editingRule) && (
        <div
          className="modal-backdrop"
          onClick={() => {
            setCreatingRule(false);
            setEditingRule(null);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label={creatingRule ? 'Create custom rule' : 'Edit rule'}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>{creatingRule ? 'Create Custom Rule' : `Edit Rule ${editingRule?.id}`}</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => {
                  setCreatingRule(false);
                  setEditingRule(null);
                }}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleSaveRule} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="rule-title">Title</label>
                <input
                  id="rule-title"
                  required
                  value={formTitle}
                  onChange={(e) => setFormTitle(e.target.value)}
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="rule-sev">Severity</label>
                  <select
                    id="rule-sev"
                    value={formSeverity}
                    onChange={(e) => setFormSeverity(e.target.value as Severity)}
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="rule-status">Status</label>
                  <select
                    id="rule-status"
                    value={formStatus}
                    onChange={(e) => setFormStatus(e.target.value as RuleStatus)}
                  >
                    <option value="draft">Draft</option>
                    <option value="testing">Testing</option>
                    <option value="active">Active</option>
                    <option value="disabled">Disabled</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="rule-attack">ATT&amp;CK IDs (comma-separated)</label>
                  <input
                    id="rule-attack"
                    value={formAttack}
                    onChange={(e) => setFormAttack(e.target.value)}
                    placeholder="T1110.001"
                  />
                </div>
                <div className="field">
                  <label htmlFor="rule-sources">Data sources (comma-separated)</label>
                  <input
                    id="rule-sources"
                    value={formSources}
                    onChange={(e) => setFormSources(e.target.value)}
                    placeholder="sshd, security"
                  />
                </div>
              </div>
              {(!editingRule || !editingRule.builtin) && (
                <div className="field">
                  <label htmlFor="rule-condition">Condition DSL</label>
                  <input
                    id="rule-condition"
                    required
                    className="mono"
                    value={formCondition}
                    onChange={(e) => setFormCondition(e.target.value)}
                    placeholder='action == "logon_failed" AND user != "healthcheck"'
                  />
                </div>
              )}
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="rule-thresh">Threshold</label>
                  <input
                    id="rule-thresh"
                    type="number"
                    min={1}
                    value={formThreshold}
                    onChange={(e) => setFormThreshold(Math.max(1, Number(e.target.value) || 1))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="rule-win">Window (seconds, optional)</label>
                  <input
                    id="rule-win"
                    type="number"
                    min={1}
                    value={formWindow}
                    onChange={(e) => setFormWindow(e.target.value)}
                    placeholder="300"
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="rule-playbook">Playbook / Suggested next steps</label>
                <textarea
                  id="rule-playbook"
                  rows={3}
                  value={formPlaybook}
                  onChange={(e) => setFormPlaybook(e.target.value)}
                />
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Saving...' : 'Save Rule'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {testingRule ? (
        <div className="modal-backdrop" onClick={() => setTestingRule(null)}>
          <div
            className="modal modal-wide"
            role="dialog"
            aria-modal="true"
            aria-label="Test rule against sample events"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>
                Test Rule {testingRule.id} — {testingRule.title}
              </h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setTestingRule(null)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleRunTest} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="rule-test-json">Sample NormalizedEvent[] JSON</label>
                <textarea
                  id="rule-test-json"
                  rows={10}
                  className="mono"
                  value={testEventsText}
                  onChange={(e) => setTestEventsText(e.target.value)}
                />
              </div>
              <div className="field checkbox-field">
                <label htmlFor="test-cj">
                  <input
                    id="test-cj"
                    type="checkbox"
                    checked={testCrownJewel}
                    onChange={(e) => setTestCrownJewel(e.target.checked)}
                  />{' '}
                  Simulate crown-jewel device escalation
                </label>
              </div>
              {testError ? (
                <div className="form-error" role="alert">
                  {testError}
                </div>
              ) : null}
              <div className="row-actions">
                <button type="submit" className="btn btn-primary" disabled={runningTest}>
                  {runningTest ? 'Replaying...' : 'Run Replay'}
                </button>
              </div>
              {testResult ? (
                <div className="token-box stack-xs">
                  <strong>
                    Matched events: {testResult.matched_count} · Simulated alerts: {testResult.alerts.length}
                  </strong>
                  <pre className="mono-raw">{JSON.stringify(testResult, null, 2)}</pre>
                </div>
              ) : null}
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
