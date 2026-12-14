import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  CaseDetail,
  CaseRecord,
  CaseReportJSON,
  CaseResolutionType,
  CaseStatus,
  Severity,
  UserRole,
} from '../types';
import { canMutateAnalyst, formatCountdownSeconds, triggerBlobDownload } from '../utils/format';

const CASE_STATUSES: CaseStatus[] = ['open', 'investigating', 'contained', 'resolved', 'closed'];
const CASE_STATUS_LABELS: Record<CaseStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
  closed: 'Closed',
};

export function CasesPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<'kanban' | 'list'>('kanban');
  const [filterStatus, setFilterStatus] = useState<CaseStatus | ''>('');
  const [filterSeverity, setFilterSeverity] = useState<Severity | ''>('');
  const [filterAssignee, setFilterAssignee] = useState('');

  const [creating, setCreating] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSev, setNewSev] = useState<Severity>('medium');
  const [newAssignee, setNewAssignee] = useState('');
  const [newTags, setNewTags] = useState('');
  const [newIncidentId, setNewIncidentId] = useState('');
  const [newAlertIds, setNewAlertIds] = useState('');
  const [savingNew, setSavingNew] = useState(false);

  const [selectedCase, setSelectedCase] = useState<CaseDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [editStatus, setEditStatus] = useState<CaseStatus>('open');
  const [editAssignee, setEditAssignee] = useState('');
  const [editResType, setEditResType] = useState<CaseResolutionType | ''>('');
  const [editResNotes, setEditResNotes] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);

  const [noteBody, setNoteBody] = useState('');
  const [addingNote, setAddingNote] = useState(false);

  const [reportTemplate, setReportTemplate] = useState<'technical' | 'management' | 'compliance'>('technical');
  const [reportFormat, setReportFormat] = useState<'json' | 'markdown' | 'html' | 'pdf'>('pdf');
  const [reportPreview, setReportPreview] = useState<CaseReportJSON | null>(null);
  const [exportingReport, setExportingReport] = useState(false);

  const canMutate = canMutateAnalyst(userRole);

  const loadCases = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getCases({
        status: filterStatus,
        severity: filterSeverity,
        assignee: filterAssignee,
      });
      setCases(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load cases.');
    } finally {
      setLoading(false);
    }
  }, [filterStatus, filterSeverity, filterAssignee]);

  useEffect(() => {
    loadCases();
  }, [loadCases, refreshTick]);

  async function openCase(caseId: string) {
    setDetailLoading(true);
    setReportPreview(null);
    setActionMsg(null);
    try {
      const detail = await api.getCaseDetail(caseId);
      setSelectedCase(detail);
      setEditStatus(detail.status);
      setEditAssignee(detail.assignee ?? '');
      setEditResType(detail.resolution_type ?? '');
      setEditResNotes(detail.resolution_notes ?? '');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load case detail.');
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleCheckSlas() {
    setError(null);
    setActionMsg(null);
    try {
      const res = await api.checkCaseSlas();
      setActionMsg(
        `Checked ${res.checked} active case(s): ${res.newly_breached.length} newly breached, ${res.all_breached.length} total breached.`,
      );
      await loadCases();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'SLA check failed.');
    }
  }

  async function handleCreateCase(e: FormEvent) {
    e.preventDefault();
    setSavingNew(true);
    setError(null);
    try {
      const created = await api.createCase({
        title: newTitle.trim(),
        description: newDesc.trim(),
        severity: newSev,
        assignee: newAssignee.trim() || null,
        tags: newTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        incident_id: newIncidentId.trim() || null,
        alert_ids: newAlertIds
          .split(',')
          .map((a) => a.trim())
          .filter(Boolean),
      });
      setCreating(false);
      setNewTitle('');
      setNewDesc('');
      setNewAssignee('');
      setNewTags('');
      setNewIncidentId('');
      setNewAlertIds('');
      await loadCases();
      await openCase(created.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create case.');
    } finally {
      setSavingNew(false);
    }
  }

  async function handleUpdateCase(e: FormEvent) {
    e.preventDefault();
    if (!selectedCase) return;
    setSavingEdit(true);
    setError(null);
    setActionMsg(null);
    try {
      await api.updateCase(selectedCase.id, {
        status: editStatus,
        assignee: editAssignee.trim(),
        ...(editResType ? { resolution_type: editResType } : {}),
        resolution_notes: editResNotes.trim(),
      });
      await loadCases();
      await openCase(selectedCase.id);
      setActionMsg(`Case ${selectedCase.id} updated.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update case.');
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleApplyExclusion() {
    if (!selectedCase?.suggested_exclusion) return;
    setSavingEdit(true);
    setError(null);
    setActionMsg(null);
    try {
      await api.updateCase(selectedCase.id, { apply_exclusion: true });
      setActionMsg(
        `Applied exclusion (${selectedCase.suggested_exclusion.field} = "${selectedCase.suggested_exclusion.value}") to rule ${selectedCase.suggested_exclusion.rule_id}.`,
      );
      await openCase(selectedCase.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to apply suggested exclusion.');
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleAddNote(e: FormEvent) {
    e.preventDefault();
    if (!selectedCase || !noteBody.trim()) return;
    setAddingNote(true);
    setError(null);
    try {
      await api.addCaseNote(selectedCase.id, { body: noteBody.trim(), note_type: 'note' });
      setNoteBody('');
      await openCase(selectedCase.id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add note.');
    } finally {
      setAddingNote(false);
    }
  }

  async function handleGenerateReport(download: boolean) {
    if (!selectedCase) return;
    setExportingReport(true);
    setError(null);
    try {
      const preview = await api.getCaseReportJson(selectedCase.id, reportTemplate);
      setReportPreview(preview);
      if (download) {
        if (reportFormat === 'json') {
          const blob = new Blob([JSON.stringify(preview, null, 2)], { type: 'application/json' });
          triggerBlobDownload(blob, `case-${selectedCase.id}-${reportTemplate}.json`);
        } else {
          const { blob, filename } = await api.downloadCaseReport(
            selectedCase.id,
            reportTemplate,
            reportFormat,
          );
          triggerBlobDownload(blob, filename);
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Report generation failed.');
    } finally {
      setExportingReport(false);
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Cases &amp; Incident Reports</h1>
          <p className="muted">
            Track investigation SLAs, false-positive rule exclusions, analyst notes, and integrity-hashed reports.
          </p>
        </div>
        <div className="row-actions wrap">
          <div className="segmented" role="group" aria-label="Case view mode">
            <button
              type="button"
              className={`seg-btn ${viewMode === 'kanban' ? 'seg-btn-active' : ''}`}
              onClick={() => setViewMode('kanban')}
            >
              Kanban
            </button>
            <button
              type="button"
              className={`seg-btn ${viewMode === 'list' ? 'seg-btn-active' : ''}`}
              onClick={() => setViewMode('list')}
            >
              List
            </button>
          </div>
          {canMutate ? (
            <>
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleCheckSlas}>
                Check SLAs
              </button>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreating(true)}>
                New Case
              </button>
            </>
          ) : null}
        </div>
      </div>

      <section className="panel">
        <div className="filter-grid">
          <div className="field">
            <label htmlFor="case-filter-status">Status</label>
            <select
              id="case-filter-status"
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value as CaseStatus | '')}
            >
              <option value="">All Statuses</option>
              {CASE_STATUSES.map((st) => (
                <option key={st} value={st}>
                  {CASE_STATUS_LABELS[st]}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="case-filter-sev">Severity</label>
            <select
              id="case-filter-sev"
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value as Severity | '')}
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="case-filter-assignee">Assignee</label>
            <input
              id="case-filter-assignee"
              value={filterAssignee}
              onChange={(e) => setFilterAssignee(e.target.value)}
              placeholder="Filter by username..."
            />
          </div>
          <div className="field checkbox-field">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setFilterStatus('');
                setFilterSeverity('');
                setFilterAssignee('');
              }}
            >
              Reset Filters
            </button>
          </div>
        </div>
      </section>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {actionMsg ? <div className="token-box">{actionMsg}</div> : null}

      {loading && cases.length === 0 ? (
        <SkeletonRows rows={6} />
      ) : cases.length === 0 ? (
        <EmptyState
          title="No cases found"
          description="Create a case from an incident or alert to track response SLAs and generate reports."
        />
      ) : viewMode === 'kanban' ? (
        <div className="kanban-board">
          {CASE_STATUSES.map((colStatus) => {
            const colCases = cases.filter((c) => c.status === colStatus);
            return (
              <section key={colStatus} className="kanban-col">
                <div className="kanban-col-head">
                  <strong>{CASE_STATUS_LABELS[colStatus]}</strong>
                  <span className="tab-count">{colCases.length}</span>
                </div>
                <div className="stack-xs">
                  {colCases.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      className="kanban-card text-left"
                      onClick={() => openCase(c.id)}
                    >
                      <div className="incident-card-top">
                        <SeverityBadge severity={c.severity} />
                        <span
                          className={`status-pill ${
                            c.sla_breached ? 'status-revoked' : 'status-online'
                          }`}
                        >
                          {c.sla_breached
                            ? 'SLA BREACHED'
                            : c.status === 'resolved' || c.status === 'closed'
                              ? 'SLA Met'
                              : formatCountdownSeconds(c.sla_remaining_seconds)}
                        </span>
                      </div>
                      <div className="cell-title">{c.title}</div>
                      <div className="muted small-meta mono">
                        {c.id} · {c.assignee || 'Unassigned'}
                      </div>
                    </button>
                  ))}
                </div>
              </section>
            );
          })}
        </div>
      ) : (
        <section className="panel">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Assignee</th>
                  <th>SLA</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr
                    key={c.id}
                    className="clickable-row"
                    onClick={() => openCase(c.id)}
                  >
                    <td className="mono">{c.id}</td>
                    <td className="cell-title">{c.title}</td>
                    <td>
                      <SeverityBadge severity={c.severity} />
                    </td>
                    <td>
                      <span className="status-pill">{c.status}</span>
                    </td>
                    <td className="mono">{c.assignee || '—'}</td>
                    <td>
                      <span
                        className={`status-pill ${
                          c.sla_breached ? 'status-revoked' : 'status-online'
                        }`}
                      >
                        {c.sla_breached
                          ? 'BREACHED'
                          : c.status === 'resolved' || c.status === 'closed'
                            ? 'Met'
                            : formatCountdownSeconds(c.sla_remaining_seconds)}
                      </span>
                    </td>
                    <td>
                      <Timestamp value={c.updated_at} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {creating ? (
        <div className="modal-backdrop" onClick={() => setCreating(false)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Create case"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>New Investigation Case</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setCreating(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleCreateCase} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="case-new-title">Title</label>
                <input
                  id="case-new-title"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="case-new-sev">Severity</label>
                  <select
                    id="case-new-sev"
                    value={newSev}
                    onChange={(e) => setNewSev(e.target.value as Severity)}
                  >
                    <option value="critical">Critical (1h SLA)</option>
                    <option value="high">High (4h SLA)</option>
                    <option value="medium">Medium (24h SLA)</option>
                    <option value="low">Low (72h SLA)</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="case-new-assignee">Assignee</label>
                  <input
                    id="case-new-assignee"
                    value={newAssignee}
                    onChange={(e) => setNewAssignee(e.target.value)}
                    placeholder="analyst username"
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="case-new-desc">Description</label>
                <textarea
                  id="case-new-desc"
                  rows={3}
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="case-new-inc">Linked Incident ID (optional)</label>
                  <input
                    id="case-new-inc"
                    className="mono"
                    value={newIncidentId}
                    onChange={(e) => setNewIncidentId(e.target.value)}
                    placeholder="inc-..."
                  />
                </div>
                <div className="field">
                  <label htmlFor="case-new-alerts">Linked Alert IDs (comma-separated)</label>
                  <input
                    id="case-new-alerts"
                    className="mono"
                    value={newAlertIds}
                    onChange={(e) => setNewAlertIds(e.target.value)}
                    placeholder="alt-..."
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="case-new-tags">Tags (comma-separated)</label>
                <input
                  id="case-new-tags"
                  value={newTags}
                  onChange={(e) => setNewTags(e.target.value)}
                  placeholder="phishing, dpdp"
                />
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary" disabled={savingNew}>
                  {savingNew ? 'Creating...' : 'Create Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {(selectedCase || detailLoading) ? (
        <div className="drawer-backdrop" onClick={() => setSelectedCase(null)}>
          <aside
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Case details"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="drawer-header">
              <div>
                <h2>{selectedCase ? `${selectedCase.id} — ${selectedCase.title}` : 'Loading case...'}</h2>
                {selectedCase ? (
                  <div className="badge-row" style={{ marginTop: 6 }}>
                    <SeverityBadge severity={selectedCase.severity} />
                    <span className="status-pill">{selectedCase.status}</span>
                    <span
                      className={`status-pill ${
                        selectedCase.sla_breached ? 'status-revoked' : 'status-online'
                      }`}
                    >
                      {selectedCase.sla_breached
                        ? 'SLA BREACHED'
                        : formatCountdownSeconds(selectedCase.sla_remaining_seconds)}
                    </span>
                  </div>
                ) : null}
              </div>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close drawer"
                onClick={() => setSelectedCase(null)}
              >
                ✕
              </button>
            </div>

            <div className="drawer-body stack-lg">
              {detailLoading || !selectedCase ? (
                <SkeletonRows rows={6} />
              ) : (
                <>
                  <section className="drawer-section">
                    <h3>Case Metadata</h3>
                    <dl className="kv-grid">
                      <dt>Description</dt>
                      <dd>{selectedCase.description || '—'}</dd>
                      <dt>Incident / Alerts</dt>
                      <dd className="mono">
                        {selectedCase.incident_id || '—'} · {selectedCase.alert_ids.length} alert(s)
                      </dd>
                      <dt>SLA Due</dt>
                      <dd>
                        <Timestamp value={selectedCase.sla_due_at} /> ({selectedCase.sla_target_minutes}m)
                      </dd>
                      <dt>Tags</dt>
                      <dd>{selectedCase.tags.join(', ') || '—'}</dd>
                    </dl>
                  </section>

                  {selectedCase.suggested_exclusion ? (
                    <section className="drawer-section">
                      <div className="token-box stack-xs">
                        <strong>False-Positive Rule Exclusion Suggested</strong>
                        <p className="muted small-meta">{selectedCase.suggested_exclusion.reason}</p>
                        <code className="mono">
                          Rule {selectedCase.suggested_exclusion.rule_id}:{' '}
                          {selectedCase.suggested_exclusion.field}{' '}
                          {selectedCase.suggested_exclusion.op} &quot;
                          {selectedCase.suggested_exclusion.value}&quot;
                        </code>
                        {canMutate ? (
                          <div>
                            <button
                              type="button"
                              className="btn btn-primary btn-xs"
                              disabled={savingEdit}
                              onClick={handleApplyExclusion}
                            >
                              Apply Exclusion to Rule
                            </button>
                          </div>
                        ) : null}
                      </div>
                    </section>
                  ) : null}

                  {canMutate ? (
                    <section className="drawer-section">
                      <h3>Update Case &amp; Resolution</h3>
                      <form onSubmit={handleUpdateCase} className="stack-md">
                        <div className="grid-2">
                          <div className="field">
                            <label htmlFor="case-edit-status">Status</label>
                            <select
                              id="case-edit-status"
                              value={editStatus}
                              onChange={(e) => setEditStatus(e.target.value as CaseStatus)}
                            >
                              {CASE_STATUSES.map((st) => (
                                <option key={st} value={st}>
                                  {CASE_STATUS_LABELS[st]}
                                </option>
                              ))}
                            </select>
                          </div>
                          <div className="field">
                            <label htmlFor="case-edit-assignee">Assignee</label>
                            <input
                              id="case-edit-assignee"
                              value={editAssignee}
                              onChange={(e) => setEditAssignee(e.target.value)}
                            />
                          </div>
                        </div>
                        <div className="grid-2">
                          <div className="field">
                            <label htmlFor="case-edit-res">Resolution Type</label>
                            <select
                              id="case-edit-res"
                              required={editStatus === 'resolved'}
                              value={editResType}
                              onChange={(e) =>
                                setEditResType(e.target.value as CaseResolutionType | '')
                              }
                            >
                              <option value="">(None)</option>
                              <option value="true_positive">True Positive</option>
                              <option value="benign_positive">Benign Positive</option>
                              <option value="false_positive">False Positive (suggest exclusion)</option>
                              <option value="duplicate">Duplicate</option>
                            </select>
                          </div>
                          <div className="field">
                            <label htmlFor="case-edit-notes">Resolution Notes</label>
                            <input
                              id="case-edit-notes"
                              value={editResNotes}
                              onChange={(e) => setEditResNotes(e.target.value)}
                            />
                          </div>
                        </div>
                        <div>
                          <button type="submit" className="btn btn-primary btn-sm" disabled={savingEdit}>
                            {savingEdit ? 'Saving...' : 'Save Changes'}
                          </button>
                        </div>
                      </form>
                    </section>
                  ) : null}

                  <section className="drawer-section">
                    <h3>Case Notes ({selectedCase.notes.length})</h3>
                    {selectedCase.notes.length === 0 ? (
                      <p className="muted small-meta">No notes added yet.</p>
                    ) : (
                      <ul className="history-list">
                        {selectedCase.notes.map((n) => (
                          <li key={n.id} className="history-item stack-xs">
                            <div className="history-head">
                              <strong className="mono">{n.author}</strong>
                              <span className="tag-pill">{n.note_type}</span>
                              <Timestamp value={n.created_at} />
                            </div>
                            <div>{n.body}</div>
                          </li>
                        ))}
                      </ul>
                    )}
                    {canMutate ? (
                      <form onSubmit={handleAddNote} className="stack-xs">
                        <label htmlFor="case-note-input" className="muted small-meta">
                          Add investigation note (plain text)
                        </label>
                        <textarea
                          id="case-note-input"
                          rows={2}
                          value={noteBody}
                          onChange={(e) => setNoteBody(e.target.value)}
                          placeholder="Record findings, containment steps, or handoff context..."
                        />
                        <div>
                          <button
                            type="submit"
                            className="btn btn-secondary btn-sm"
                            disabled={addingNote || !noteBody.trim()}
                          >
                            {addingNote ? 'Adding...' : 'Add Note'}
                          </button>
                        </div>
                      </form>
                    ) : null}
                  </section>

                  <section className="drawer-section">
                    <h3>Incident Reports &amp; Evidence Integrity</h3>
                    <div className="grid-2">
                      <div className="field">
                        <label htmlFor="rep-tmpl">Template</label>
                        <select
                          id="rep-tmpl"
                          value={reportTemplate}
                          onChange={(e) =>
                            setReportTemplate(
                              e.target.value as 'technical' | 'management' | 'compliance',
                            )
                          }
                        >
                          <option value="technical">Technical</option>
                          <option value="management">Management (1-page)</option>
                          <option value="compliance">Compliance (DPDP / CERT-In)</option>
                        </select>
                      </div>
                      <div className="field">
                        <label htmlFor="rep-fmt">Download Format</label>
                        <select
                          id="rep-fmt"
                          value={reportFormat}
                          onChange={(e) =>
                            setReportFormat(
                              e.target.value as 'json' | 'markdown' | 'html' | 'pdf',
                            )
                          }
                        >
                          <option value="pdf">PDF (.pdf)</option>
                          <option value="markdown">Markdown (.md)</option>
                          <option value="html">HTML (.html)</option>
                          <option value="json">JSON (.json)</option>
                        </select>
                      </div>
                    </div>
                    <div className="row-actions wrap">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={exportingReport}
                        onClick={() => handleGenerateReport(false)}
                      >
                        Preview &amp; Compute SHA-256
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={exportingReport}
                        onClick={() => handleGenerateReport(true)}
                      >
                        {exportingReport ? 'Generating...' : `Download ${reportFormat.toUpperCase()}`}
                      </button>
                    </div>
                    {reportPreview ? (
                      <div className="token-box stack-xs">
                        <div className="small-meta">
                          <strong>Evidence SHA-256:</strong>{' '}
                          <span className="mono break-all">{reportPreview.evidence_sha256}</span>
                        </div>
                        <div className="small-meta muted">
                          Tenant: {reportPreview.tenant.name} · Generated:{' '}
                          <Timestamp value={reportPreview.generated_at} />
                        </div>
                        {reportPreview.executive_brief ? (
                          <div>{reportPreview.executive_brief}</div>
                        ) : null}
                        <ul className="plain-list small-meta">
                          {reportPreview.recommendations.map((rec, i) => (
                            <li key={i}>{rec}</li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </section>
                </>
              )}
            </div>
          </aside>
        </div>
      ) : null}
    </div>
  );
}
