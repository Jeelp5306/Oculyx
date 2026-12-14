import { useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import type { AlertDetail, AlertStatus, UserRole } from '../types';
import { canMutateAnalyst, explainSeverity } from '../utils/format';
import { EntityLink } from './EntityLink';
import { ExplainPanel } from './ExplainPanel';
import { SeverityBadge } from './SeverityBadge';
import { AlertStatusBadge, ErrorState, SkeletonRows } from './StateBlocks';
import { Timestamp } from './Timestamp';

export function AlertDrawer({
  alertId,
  userRole,
  onClose,
  onUpdated,
  onOpenEventInExplorer,
}: {
  alertId: string | null;
  userRole: UserRole;
  onClose: () => void;
  onUpdated: () => void;
  onOpenEventInExplorer: (deviceId: string) => void;
}) {
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflictMsg, setConflictMsg] = useState<string | null>(null);

  const [assignee, setAssignee] = useState('');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const canTriage = canMutateAnalyst(userRole);

  async function loadDetail(id: string) {
    setLoading(true);
    setError(null);
    setConflictMsg(null);
    setActionError(null);
    try {
      const data = await api.getAlertDetail(id);
      setDetail(data);
      setAssignee(data.assignee || '');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load alert details.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!alertId) {
      setDetail(null);
      return;
    }
    loadDetail(alertId);
  }, [alertId]);

  useEffect(() => {
    if (!alertId) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [alertId, onClose]);

  if (!alertId) return null;

  async function submitUpdate(nextStatus?: AlertStatus, overrideReason?: string) {
    if (!detail) return;
    setActionError(null);
    setConflictMsg(null);

    const effectiveReason = (overrideReason ?? reason).trim();
    if ((nextStatus === 'closed' || nextStatus === 'false_positive') && !effectiveReason) {
      setActionError('A reason is required when closing an alert or marking it false positive.');
      return;
    }

    setSaving(true);
    try {
      await api.updateAlert(detail.alert_id, {
        version: detail.version,
        status: nextStatus,
        assignee: assignee.trim() || undefined,
        reason: effectiveReason || undefined,
      });
      setReason('');
      await loadDetail(detail.alert_id);
      onUpdated();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setConflictMsg('This alert was updated by someone else. Reload the latest version before retrying.');
      } else if (err instanceof ApiError) {
        setActionError(err.message);
      } else {
        setActionError('Failed to update alert.');
      }
    } finally {
      setSaving(false);
    }
  }

  function handleSaveCommentOrAssign(e: FormEvent) {
    e.preventDefault();
    submitUpdate(undefined);
  }

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Alert details"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div>
            <span className="muted mono">{alertId}</span>
            <h2>{detail ? detail.rule_title : 'Loading alert...'}</h2>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close drawer">
            ✕
          </button>
        </div>

        <div className="drawer-body">
          {loading ? <SkeletonRows rows={6} /> : null}
          {error ? <ErrorState message={error} onRetry={() => loadDetail(alertId)} /> : null}

          {detail && !loading ? (
            <div className="stack-lg">
              <section className="drawer-section">
                <div className="badge-row">
                  <SeverityBadge severity={detail.severity} />
                  <AlertStatusBadge status={detail.status} />
                  <span className="tag-pill mono">v{detail.version}</span>
                  <span className="tag-pill">Count: {detail.count}</span>
                </div>

                <dl className="kv-grid">
                  <dt>Rule</dt>
                  <dd className="mono">{detail.rule_id}</dd>
                  <dt>MITRE ATT&amp;CK</dt>
                  <dd>
                    {detail.attack_ids.length > 0 ? (
                      <div className="badge-row">
                        {detail.attack_ids.map((id) => (
                          <span key={id} className="tag-pill mono">
                            {id}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span className="muted">None</span>
                    )}
                  </dd>
                  <dt>Device / Host</dt>
                  <dd>
                    <div className="badge-row">
                      <EntityLink type="host" value={detail.device_hostname || detail.device_id} />
                      <button
                        type="button"
                        className="link-btn small-meta"
                        onClick={() => onOpenEventInExplorer(detail.device_id)}
                      >
                        Filter logs ({detail.device_id} · {detail.device_os})
                      </button>
                    </div>
                  </dd>
                  <dt>User</dt>
                  <dd>
                    {detail.user ? <EntityLink type="user" value={detail.user} /> : <span className="muted">—</span>}
                  </dd>
                  {detail.target_user ? (
                    <>
                      <dt>Target user</dt>
                      <dd>
                        <EntityLink type="user" value={detail.target_user} />
                      </dd>
                    </>
                  ) : null}
                  <dt>First seen</dt>
                  <dd>
                    <Timestamp value={detail.first_seen} />
                  </dd>
                  <dt>Last seen</dt>
                  <dd>
                    <Timestamp value={detail.last_seen} />
                  </dd>
                  <dt>Severity rationale</dt>
                  <dd>
                    Rule {detail.rule_id} matched ({detail.severity.toUpperCase()}
                    {detail.rule && detail.rule.severity !== detail.severity
                      ? `; escalated from ${detail.rule.severity.toUpperCase()} for crown-jewel asset`
                      : ''}
                    )
                  </dd>
                </dl>
              </section>

              <section className="drawer-section">
                <ExplainPanel
                  kind="alert"
                  targetId={detail.alert_id}
                  attackIds={detail.attack_ids}
                />
              </section>

              {detail.rule?.playbook || (detail.rule?.false_positives.length ?? 0) > 0 ? (
                <section className="drawer-section">
                  <h3>Suggested Next Steps &amp; Triage Notes</h3>
                  {detail.rule?.playbook ? <p>{detail.rule.playbook}</p> : null}
                  {detail.rule && detail.rule.false_positives.length > 0 ? (
                    <div className="stack-xs">
                      <span className="muted">Common false positives:</span>
                      <ul className="plain-list">
                        {detail.rule.false_positives.map((fp, i) => (
                          <li key={i}>{fp}</li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </section>
              ) : null}

              <section className="drawer-section">
                <h3>Triage Actions</h3>
                {!canTriage ? (
                  <p className="muted">Read-only access: your role cannot modify alert state.</p>
                ) : (
                  <form onSubmit={handleSaveCommentOrAssign} className="stack-md">
                    {conflictMsg ? (
                      <div className="form-error" role="alert">
                        <span>{conflictMsg} </span>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => loadDetail(detail.alert_id)}
                        >
                          Reload latest
                        </button>
                      </div>
                    ) : null}
                    {actionError ? (
                      <div className="form-error" role="alert">
                        {actionError}
                      </div>
                    ) : null}

                    <div className="grid-2">
                      <div className="field">
                        <label htmlFor="alert-assignee">Assignee</label>
                        <input
                          id="alert-assignee"
                          type="text"
                          value={assignee}
                          onChange={(e) => setAssignee(e.target.value)}
                          placeholder="analyst1"
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="alert-reason">Reason / Comment (required for Close / FP)</label>
                        <input
                          id="alert-reason"
                          type="text"
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          placeholder="Approved admin change or investigation note..."
                        />
                      </div>
                    </div>

                    <div className="row-actions wrap">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={saving || detail.status === 'acknowledged'}
                        onClick={() => submitUpdate('acknowledged')}
                      >
                        Acknowledge
                      </button>
                      <button type="submit" className="btn btn-secondary btn-sm" disabled={saving}>
                        Save Assignee / Comment
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={saving}
                        onClick={() => submitUpdate('closed')}
                      >
                        Close Alert
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={saving}
                        onClick={() => submitUpdate('false_positive')}
                      >
                        Mark False Positive
                      </button>
                    </div>
                  </form>
                )}
              </section>

              <section className="drawer-section">
                <h3>Related Events Timeline ({detail.related_events.length})</h3>
                {detail.related_events.length === 0 ? (
                  <p className="muted">No raw events stored for this alert (e.g. heartbeat silence R008).</p>
                ) : (
                  <div className="stack-md">
                    {detail.related_events.map((ev) => (
                      <div key={ev.event_id} className="event-card">
                        <div className="event-card-head">
                          <SeverityBadge severity={ev.severity} />
                          <span className="mono">{ev.source}</span>
                          {ev.event_code ? <span className="tag-pill mono">#{ev.event_code}</span> : null}
                          <Timestamp value={ev.event_time} />
                        </div>
                        <p className="event-msg">{ev.message}</p>
                        <div className="badge-row small-meta muted">
                          <span>Why: {explainSeverity(ev)}</span>
                          <EntityLink type="host" value={ev.device.hostname || ev.device.id} />
                          {ev.user ? <EntityLink type="user" value={ev.user} /> : null}
                          {ev.src_ip ? <EntityLink type="ip" value={ev.src_ip} /> : null}
                          {ev.process?.command_line ? (
                            <EntityLink
                              type="process"
                              value={ev.process.command_line}
                              label={
                                ev.process.command_line.length > 36
                                  ? `${ev.process.command_line.slice(0, 36)}…`
                                  : ev.process.command_line
                              }
                            />
                          ) : null}
                        </div>
                        {ev.process?.command_line ? (
                          <pre className="mono-raw">{ev.process.command_line}</pre>
                        ) : null}
                        <pre className="mono-raw">{ev.raw}</pre>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="drawer-section">
                <h3>Alert History ({detail.history.length})</h3>
                {detail.history.length === 0 ? (
                  <p className="muted">No status changes yet.</p>
                ) : (
                  <ul className="history-list">
                    {detail.history.map((h, idx) => (
                      <li key={idx} className="history-item">
                        <div className="history-head">
                          <strong>{h.actor}</strong>
                          <AlertStatusBadge status={h.status} />
                          <Timestamp value={h.timestamp} />
                        </div>
                        {h.assignee ? <div className="muted">Assignee: {h.assignee}</div> : null}
                        {h.reason ? <div className="history-reason">{h.reason}</div> : null}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
