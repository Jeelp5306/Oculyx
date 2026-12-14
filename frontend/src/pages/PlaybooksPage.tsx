import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink, normalizeEntityType } from '../components/EntityLink';
import { EmptyState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  PlaybookAction,
  PlaybookAllowlistEntry,
  PlaybookRecord,
  PlaybookRunRecord,
  PlaybookStep,
  UserRole,
} from '../types';
import { canMutateAdmin, canMutateAnalyst } from '../utils/format';

type PlaybookTab = 'playbooks' | 'runs' | 'allowlist';

export function PlaybooksPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [tab, setTab] = useState<PlaybookTab>('playbooks');
  const [playbooks, setPlaybooks] = useState<PlaybookRecord[]>([]);
  const [runs, setRuns] = useState<PlaybookRunRecord[]>([]);
  const [allowlist, setAllowlist] = useState<PlaybookAllowlistEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const [runStatusFilter, setRunStatusFilter] = useState('');
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);

  const [creatingPb, setCreatingPb] = useState(false);
  const [pbName, setPbName] = useState('');
  const [pbSevs, setPbSevs] = useState('critical, high');
  const [pbRules, setPbRules] = useState('');
  const [pbAction, setPbAction] = useState<PlaybookAction>('block_ip');
  const [pbStepTarget, setPbStepTarget] = useState('');
  const [pbAutoApprove, setPbAutoApprove] = useState(false);

  const [runningPb, setRunningPb] = useState<PlaybookRecord | null>(null);
  const [runTarget, setRunTarget] = useState('');
  const [runTargetType, setRunTargetType] = useState('');
  const [runDryRun, setRunDryRun] = useState(true);
  const [runAlertId, setRunAlertId] = useState('');
  const [runIncidentId, setRunIncidentId] = useState('');

  const [alType, setAlType] = useState('ip');
  const [alValue, setAlValue] = useState('');
  const [alReason, setAlReason] = useState('');

  const canMutate = canMutateAnalyst(userRole);
  const isAdmin = canMutateAdmin(userRole);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [pbRes, runsRes, alRes] = await Promise.all([
        api.getPlaybooks(),
        api.getPlaybookRuns(runStatusFilter || undefined),
        api.getPlaybookAllowlist(),
      ]);
      setPlaybooks(pbRes.items);
      setRuns(runsRes.items);
      setAllowlist(alRes.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load playbooks.');
    } finally {
      setLoading(false);
    }
  }, [runStatusFilter]);

  useEffect(() => {
    loadAll();
  }, [loadAll, refreshTick]);

  async function handleCreatePlaybook(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setActionMsg(null);
    const step: PlaybookStep = {
      action: pbAction,
      ...(pbStepTarget.trim() ? { target: pbStepTarget.trim() } : {}),
    };
    try {
      await api.createPlaybook({
        name: pbName.trim(),
        trigger: {
          severities: pbSevs
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean),
          rule_ids: pbRules
            .split(',')
            .map((r) => r.trim())
            .filter(Boolean),
        },
        steps: [step],
        enabled: true,
        auto_approve: pbAutoApprove,
      });
      setCreatingPb(false);
      setPbName('');
      setPbStepTarget('');
      setActionMsg('Playbook created.');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create playbook.');
    }
  }

  async function handleRunPlaybook(e: FormEvent) {
    e.preventDefault();
    if (!runningPb) return;
    setError(null);
    setActionMsg(null);
    try {
      const run = await api.runPlaybook(runningPb.id, {
        ...(runTarget.trim() ? { target: runTarget.trim() } : {}),
        ...(runTargetType.trim() ? { target_type: runTargetType.trim() } : {}),
        ...(runAlertId.trim() ? { alert_id: runAlertId.trim() } : {}),
        ...(runIncidentId.trim() ? { incident_id: runIncidentId.trim() } : {}),
        dry_run: runDryRun,
      });
      setRunningPb(null);
      setRunTarget('');
      setRunAlertId('');
      setRunIncidentId('');
      setTab('runs');
      setActionMsg(`Playbook run ${run.id} recorded with status '${run.status}'.`);
      await loadAll();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.code === 'allowlist_protected'
            ? `Refused by safety allowlist: ${err.message}`
            : err.message
          : 'Playbook run failed.',
      );
    }
  }

  async function handleApproveRun(runId: string) {
    setError(null);
    setActionMsg(null);
    try {
      const updated = await api.approvePlaybookRun(runId, 'Approved via SOC console');
      setActionMsg(`Approved & executed run ${updated.id}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Approval failed.');
    }
  }

  async function handleRollbackRun(runId: string) {
    setError(null);
    setActionMsg(null);
    try {
      const updated = await api.rollbackPlaybookRun(runId, 'Rolled back via SOC console');
      setActionMsg(`Rolled back run ${updated.id}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Rollback failed.');
    }
  }

  async function handleAddAllowlist(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setActionMsg(null);
    try {
      await api.addPlaybookAllowlist({
        entity_type: alType,
        value: alValue.trim(),
        reason: alReason.trim(),
      });
      setAlValue('');
      setAlReason('');
      setActionMsg('Added protected target to safety allowlist.');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add allowlist entry.');
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Response Playbooks</h1>
          <p className="muted">
            Approval-gated containment actions, dry-run simulation, reversible rollbacks, and safety allowlist.
          </p>
        </div>
        <div className="row-actions wrap">
          <div className="segmented" role="tablist" aria-label="Playbook tabs">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'playbooks'}
              className={`seg-btn ${tab === 'playbooks' ? 'seg-btn-active' : ''}`}
              onClick={() => setTab('playbooks')}
            >
              Playbooks ({playbooks.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'runs'}
              className={`seg-btn ${tab === 'runs' ? 'seg-btn-active' : ''}`}
              onClick={() => setTab('runs')}
            >
              Runs ({runs.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'allowlist'}
              className={`seg-btn ${tab === 'allowlist' ? 'seg-btn-active' : ''}`}
              onClick={() => setTab('allowlist')}
            >
              Safety Allowlist ({allowlist.length})
            </button>
          </div>
          {canMutate ? (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreatingPb(true)}>
              New Playbook
            </button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {actionMsg ? <div className="token-box">{actionMsg}</div> : null}

      {loading && playbooks.length === 0 && runs.length === 0 ? (
        <SkeletonRows rows={5} />
      ) : null}

      {tab === 'playbooks' ? (
        <section className="panel">
          {playbooks.length === 0 ? (
            <EmptyState
              title="No playbooks configured"
              description="Create a playbook to automate IP blocks, user disables, host isolation, or notifications."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID / Name</th>
                    <th>Steps</th>
                    <th>Trigger</th>
                    <th>Approval</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {playbooks.map((pb) => (
                    <tr key={pb.id}>
                      <td>
                        <div className="cell-title">{pb.name}</div>
                        <div className="mono small-meta muted">{pb.id}</div>
                      </td>
                      <td className="mono">
                        {pb.steps.map((s) => `${s.action}${s.target ? `(${s.target})` : ''}`).join(' -> ')}
                      </td>
                      <td className="small-meta">
                        {pb.trigger.severities?.length ? `sev: ${pb.trigger.severities.join(', ')}` : 'manual'}{' '}
                        {pb.trigger.rule_ids?.length ? `· rules: ${pb.trigger.rule_ids.join(', ')}` : ''}
                      </td>
                      <td>
                        <span className={`status-pill ${pb.auto_approve ? 'status-delayed' : 'status-online'}`}>
                          {pb.auto_approve ? 'Auto-Approve' : 'Analyst Approval'}
                        </span>
                      </td>
                      <td>
                        {canMutate ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            onClick={() => {
                              setRunningPb(pb);
                              setRunDryRun(true);
                              setError(null);
                            }}
                          >
                            Run / Dry-Run
                          </button>
                        ) : (
                          <span className="muted small-meta">Read-only</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {tab === 'runs' ? (
        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>Playbook Execution Runs</h2>
            <select
              aria-label="Filter runs by status"
              value={runStatusFilter}
              onChange={(e) => setRunStatusFilter(e.target.value)}
            >
              <option value="">All Statuses</option>
              <option value="pending_approval">Pending Approval</option>
              <option value="completed">Completed</option>
              <option value="dry_run">Dry Run</option>
              <option value="rolled_back">Rolled Back</option>
            </select>
          </div>
          {runs.length === 0 ? (
            <EmptyState
              title="No playbook runs yet"
              description="Run or dry-run a playbook to see approval queues, execution logs, and rollback options."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Run ID</th>
                    <th>Playbook</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Approver</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => {
                    const reversible =
                      run.status === 'completed' && (run.rollback?.steps?.length ?? 0) > 0;
                    const expanded = expandedRunId === run.id;
                    const entType =
                      run.target_type === 'ip' || run.target_type === 'user' || run.target_type === 'host'
                        ? normalizeEntityType(run.target_type)
                        : null;
                    return (
                      <>
                        <tr key={run.id}>
                          <td className="mono">{run.id}</td>
                          <td className="mono">{run.playbook_id}</td>
                          <td>
                            {run.target && entType ? (
                              <EntityLink type={entType} value={run.target} />
                            ) : (
                              <span className="mono">{run.target || '—'}</span>
                            )}
                          </td>
                          <td>
                            <span
                              className={`status-pill ${
                                run.status === 'pending_approval'
                                  ? 'status-delayed'
                                  : run.status === 'completed'
                                    ? 'status-online'
                                    : ''
                              }`}
                            >
                              {run.status}
                            </span>
                            {run.dry_run ? <span className="flag-pill">dry-run</span> : null}
                          </td>
                          <td className="mono">{run.approver || '—'}</td>
                          <td>
                            <Timestamp value={run.created_at} />
                          </td>
                          <td>
                            <div className="row-actions wrap">
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => setExpandedRunId(expanded ? null : run.id)}
                              >
                                {expanded ? 'Hide Log' : 'Log'}
                              </button>
                              {canMutate && run.status === 'pending_approval' ? (
                                <button
                                  type="button"
                                  className="btn btn-primary btn-xs"
                                  onClick={() => handleApproveRun(run.id)}
                                >
                                  Approve
                                </button>
                              ) : null}
                              {canMutate && reversible ? (
                                <button
                                  type="button"
                                  className="btn btn-danger btn-xs"
                                  onClick={() => handleRollbackRun(run.id)}
                                >
                                  Rollback
                                </button>
                              ) : null}
                            </div>
                          </td>
                        </tr>
                        {expanded ? (
                          <tr key={`${run.id}-log`} className="expanded-row">
                            <td colSpan={7}>
                              <pre className="mono-raw">{JSON.stringify(run.log, null, 2)}</pre>
                            </td>
                          </tr>
                        ) : null}
                      </>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {tab === 'allowlist' ? (
        <div className="stack-lg">
          <section className="panel stack-md">
            <h2>Built-in &amp; Tenant Safety Allowlist</h2>
            <p className="muted small-meta">
              Loopback/RFC1918 internal IPs, Domain Controllers, protected assets tagged{' '}
              <code>dc</code>/<code>protected</code>/<code>allowlist</code>, and privileged/service
              accounts (<code>root</code>, <code>administrator</code>, <code>ceo</code>, <code>svc-*</code>)
              are automatically protected from containment actions.
            </p>
            {isAdmin ? (
              <form onSubmit={handleAddAllowlist} className="dsl-filter-row">
                <select value={alType} onChange={(e) => setAlType(e.target.value)}>
                  <option value="ip">IP</option>
                  <option value="cidr">CIDR</option>
                  <option value="host">Host</option>
                  <option value="device">Device</option>
                  <option value="user">User</option>
                  <option value="account">Account</option>
                </select>
                <input
                  required
                  value={alValue}
                  onChange={(e) => setAlValue(e.target.value)}
                  placeholder="Target value (e.g. 198.51.100.10)"
                />
                <input
                  value={alReason}
                  onChange={(e) => setAlReason(e.target.value)}
                  placeholder="Protection reason..."
                />
                <button type="submit" className="btn btn-primary btn-sm">
                  Add Protected Target
                </button>
              </form>
            ) : null}
          </section>

          <section className="panel">
            {allowlist.length === 0 ? (
              <EmptyState
                title="No custom allowlist targets"
                description="Built-in infrastructure protections remain active. Add tenant-specific critical targets above."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Value</th>
                      <th>Reason</th>
                      <th>Created By</th>
                      <th>Created At</th>
                    </tr>
                  </thead>
                  <tbody>
                    {allowlist.map((entry) => (
                      <tr key={entry.id}>
                        <td className="mono">{entry.entity_type}</td>
                        <td className="mono">{entry.value}</td>
                        <td>{entry.reason || '—'}</td>
                        <td className="mono">{entry.created_by}</td>
                        <td>
                          <Timestamp value={entry.created_at} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}

      {creatingPb ? (
        <div className="modal-backdrop" onClick={() => setCreatingPb(false)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Create playbook"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>New Response Playbook</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setCreatingPb(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleCreatePlaybook} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="pb-name">Playbook Name</label>
                <input
                  id="pb-name"
                  required
                  value={pbName}
                  onChange={(e) => setPbName(e.target.value)}
                  placeholder="Block Brute-Force Source IP"
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="pb-action">Action</label>
                  <select
                    id="pb-action"
                    value={pbAction}
                    onChange={(e) => setPbAction(e.target.value as PlaybookAction)}
                  >
                    <option value="block_ip">block_ip (reversible)</option>
                    <option value="disable_user">disable_user (reversible)</option>
                    <option value="isolate_host">isolate_host (reversible)</option>
                    <option value="notify">notify</option>
                    <option value="create_ticket">create_ticket</option>
                    <option value="run_enrichment">run_enrichment</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="pb-target">Fixed Target (optional)</label>
                  <input
                    id="pb-target"
                    value={pbStepTarget}
                    onChange={(e) => setPbStepTarget(e.target.value)}
                    placeholder="Leave blank to supply at run time"
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="pb-sevs">Trigger Severities</label>
                  <input
                    id="pb-sevs"
                    value={pbSevs}
                    onChange={(e) => setPbSevs(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pb-rules">Trigger Rule IDs (optional)</label>
                  <input
                    id="pb-rules"
                    value={pbRules}
                    onChange={(e) => setPbRules(e.target.value)}
                    placeholder="R002, R006"
                  />
                </div>
              </div>
              <div className="field checkbox-field">
                <label htmlFor="pb-auto">
                  <input
                    id="pb-auto"
                    type="checkbox"
                    checked={pbAutoApprove}
                    onChange={(e) => setPbAutoApprove(e.target.checked)}
                  />{' '}
                  Auto-approve execution (skip analyst approval queue)
                </label>
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Save Playbook
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {runningPb ? (
        <div className="modal-backdrop" onClick={() => setRunningPb(null)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Run playbook"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Run Playbook: {runningPb.name}</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setRunningPb(null)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleRunPlaybook} className="modal-body stack-md">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="run-target">Target (IP / User / Host)</label>
                  <input
                    id="run-target"
                    value={runTarget}
                    onChange={(e) => setRunTarget(e.target.value)}
                    placeholder="e.g. 203.0.113.50 or jdoe"
                  />
                </div>
                <div className="field">
                  <label htmlFor="run-ttype">Target Type (optional)</label>
                  <select
                    id="run-ttype"
                    value={runTargetType}
                    onChange={(e) => setRunTargetType(e.target.value)}
                  >
                    <option value="">Auto from action</option>
                    <option value="ip">ip</option>
                    <option value="user">user</option>
                    <option value="host">host</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="run-alert">Alert ID (optional context)</label>
                  <input
                    id="run-alert"
                    className="mono"
                    value={runAlertId}
                    onChange={(e) => setRunAlertId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="run-inc">Incident ID (optional context)</label>
                  <input
                    id="run-inc"
                    className="mono"
                    value={runIncidentId}
                    onChange={(e) => setRunIncidentId(e.target.value)}
                  />
                </div>
              </div>
              <div className="field checkbox-field">
                <label htmlFor="run-dry">
                  <input
                    id="run-dry"
                    type="checkbox"
                    checked={runDryRun}
                    onChange={(e) => setRunDryRun(e.target.checked)}
                  />{' '}
                  Dry-run mode (log planned action without executing containment)
                </label>
              </div>
              {error ? (
                <div className="form-error" role="alert">
                  {error}
                </div>
              ) : null}
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  {runDryRun ? 'Execute Dry-Run' : 'Queue / Run Playbook'}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
