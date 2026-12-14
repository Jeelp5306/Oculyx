import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink } from '../components/EntityLink';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  AuditChainProof,
  CertinSummary,
  DPDPBreachRecord,
  DPDPFullSummary,
  RetentionEnforceProof,
  Severity,
  UserRole,
} from '../types';
import {
  canMutateAdmin,
  canMutateAnalyst,
  formatCountdownSeconds,
  triggerBlobDownload,
} from '../utils/format';

type ComplianceTab = 'dpdp' | 'certin';

export function CompliancePage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [tab, setTab] = useState<ComplianceTab>('dpdp');
  const canMutate = canMutateAnalyst(userRole);
  const isAdmin = canMutateAdmin(userRole);

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>India Compliance (DPDP Act &amp; CERT-In)</h1>
          <p className="muted">
            Data fiduciary inventory, breach &amp; rights workflows, 180-day log retention, 6-hour CERT-In reporting, NTP sync, and tamper-evident audit chain.
          </p>
        </div>
        <div className="segmented" role="tablist" aria-label="Compliance frameworks">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'dpdp'}
            className={`seg-btn ${tab === 'dpdp' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('dpdp')}
          >
            DPDP Act
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'certin'}
            className={`seg-btn ${tab === 'certin' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('certin')}
          >
            CERT-In Directions
          </button>
        </div>
      </div>

      {tab === 'dpdp' ? <DpdpTab canMutate={canMutate} refreshTick={refreshTick} /> : null}
      {tab === 'certin' ? <CertinTab isAdmin={isAdmin} refreshTick={refreshTick} /> : null}
    </div>
  );
}

function DpdpTab({ canMutate, refreshTick }: { canMutate: boolean; refreshTick: number }) {
  const [summary, setSummary] = useState<DPDPFullSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [newBreachOpen, setNewBreachOpen] = useState(false);
  const [bTitle, setBTitle] = useState('');
  const [bDesc, setBDesc] = useState('');
  const [bSev, setBSev] = useState<Severity>('high');
  const [bAssets, setBAssets] = useState('');
  const [bCats, setBCats] = useState('personal_identifiable_data');
  const [bPrincipals, setBPrincipals] = useState(0);

  const [editBreach, setEditBreach] = useState<DPDPBreachRecord | null>(null);
  const [ebStatus, setEbStatus] = useState('assessed');
  const [ebNotes, setEbNotes] = useState('');

  const [newConsentOpen, setNewConsentOpen] = useState(false);
  const [cRef, setCRef] = useState('');
  const [cType, setCType] = useState('access');
  const [cPurpose, setCPurpose] = useState('');
  const [cDetails, setCDetails] = useState('');
  const [cDueDays, setCDueDays] = useState(30);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setSummary(await api.getDpdpSummary());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load DPDP summary.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  async function handleExport(fmt: 'json' | 'markdown' | 'html') {
    setError(null);
    try {
      const { blob, filename } = await api.downloadDpdpReadiness(fmt);
      triggerBlobDownload(blob, filename);
      setMsg(`Downloaded ${filename}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'DPDP export failed.');
    }
  }

  async function handleCreateBreach(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createDpdpBreach({
        title: bTitle.trim(),
        description: bDesc.trim(),
        severity: bSev,
        affected_assets: bAssets
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        data_categories: bCats
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        affected_principals_count: bPrincipals,
      });
      setNewBreachOpen(false);
      setBTitle('');
      setBDesc('');
      setMsg('Personal-data breach workflow item created.');
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create breach record.');
    }
  }

  async function handleUpdateBreach(e: FormEvent) {
    e.preventDefault();
    if (!editBreach) return;
    setError(null);
    try {
      await api.updateDpdpBreach(editBreach.id, {
        status: ebStatus,
        notes: ebNotes.trim(),
      });
      setEditBreach(null);
      setMsg(`Breach ${editBreach.id} updated to '${ebStatus}'.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update breach.');
    }
  }

  async function handleCreateConsent(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createDpdpConsent({
        principal_ref: cRef.trim(),
        request_type: cType,
        purpose: cPurpose.trim(),
        details: cDetails.trim(),
        due_days: cDueDays,
      });
      setNewConsentOpen(false);
      setCRef('');
      setCPurpose('');
      setCDetails('');
      setMsg('Data principal rights request logged.');
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to log rights request.');
    }
  }

  async function handleUpdateConsentStatus(requestId: string, nextStatus: string) {
    setError(null);
    try {
      await api.updateDpdpConsent(requestId, { status: nextStatus });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update rights request.');
    }
  }

  if (loading && !summary) return <SkeletonRows rows={6} />;
  if (error && !summary) return <ErrorState message={error} onRetry={load} />;
  if (!summary) return null;

  return (
    <div className="stack-lg">
      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {msg ? <div className="token-box">{msg}</div> : null}

      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>DPDP Readiness Overview</h2>
            <p className="muted small-meta">
              Status: <strong>{summary.readiness_status}</strong> · {summary.met_count} met,{' '}
              {summary.partial_count} partial, {summary.gap_count} gap(s)
            </p>
          </div>
          <div className="row-actions wrap">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => handleExport('json')}
            >
              Export JSON
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => handleExport('markdown')}
            >
              Export MD
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => handleExport('html')}
            >
              Export HTML
            </button>
          </div>
        </div>
        <div className="health-summary-row">
          <div className="health-stat">
            <span className="muted small-meta">Readiness Score</span>
            <strong>{summary.readiness_score}%</strong>
          </div>
          <div className="health-stat">
            <span className="muted small-meta">PII Assets</span>
            <strong>{summary.inventory_summary.personal_data_assets}</strong>
          </div>
          <div className="health-stat">
            <span className="muted small-meta">Open Breaches</span>
            <strong>{summary.breach_summary.open}</strong>
          </div>
          <div className="health-stat">
            <span className="muted small-meta">Open Rights Requests</span>
            <strong>{summary.consent_summary.open}</strong>
          </div>
        </div>
      </section>

      <section className="panel stack-md">
        <h2>DPDP Controls Readiness Matrix</h2>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Control ID</th>
                <th>Obligation</th>
                <th>Status</th>
                <th>Live SIEM Evidence</th>
              </tr>
            </thead>
            <tbody>
              {summary.controls.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.id}</td>
                  <td className="cell-title">{c.obligation}</td>
                  <td>
                    <span
                      className={`status-pill ${
                        c.status === 'met'
                          ? 'status-online'
                          : c.status === 'partial'
                            ? 'status-delayed'
                            : 'status-revoked'
                      }`}
                    >
                      {c.status.toUpperCase()}
                    </span>
                  </td>
                  <td>{c.evidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel stack-md">
        <h2>Data Fiduciary Asset Inventory ({summary.inventory.length})</h2>
        {summary.inventory.length === 0 ? (
          <EmptyState
            title="No personal-data assets tagged"
            description="Mark assets with 'Holds Personal Data' in Context -> Assets to populate the fiduciary inventory."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Owner / Steward</th>
                  <th>Purpose</th>
                  <th>Data Categories</th>
                  <th>Retention</th>
                  <th>Open Alerts</th>
                </tr>
              </thead>
              <tbody>
                {summary.inventory.map((item) => (
                  <tr key={item.asset_id}>
                    <td>
                      <EntityLink type="host" value={item.hostname} />
                    </td>
                    <td className="mono">{item.owner || 'Unassigned'}</td>
                    <td>{item.purpose}</td>
                    <td className="mono">{item.data_categories.join(', ')}</td>
                    <td className="mono">{item.retention_days}d</td>
                    <td>
                      <span
                        className={`status-pill ${
                          item.open_alerts_count > 0 ? 'status-revoked' : 'status-online'
                        }`}
                      >
                        {item.open_alerts_count}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <h2>Personal Data Breach Workflow ({summary.breaches.length})</h2>
          {canMutate ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setNewBreachOpen(true)}
            >
              Log Breach Candidate
            </button>
          ) : null}
        </div>
        {summary.breaches.length === 0 ? (
          <EmptyState
            title="No DPDP breach records"
            description="Alerts on personal-data assets auto-flag candidates here, or you can log one manually."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID / Title</th>
                  <th>Status</th>
                  <th>Affected Assets</th>
                  <th>CERT-In (6h)</th>
                  <th>Data Protection Board (72h)</th>
                  {canMutate ? <th>Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {summary.breaches.map((b) => (
                  <tr key={b.id}>
                    <td>
                      <div className="cell-title">{b.title}</div>
                      <div className="mono small-meta muted">
                        {b.id} · {b.severity} · {b.affected_principals_count} principal(s)
                      </div>
                    </td>
                    <td>
                      <span className="status-pill">{b.status}</span>
                    </td>
                    <td className="mono">{b.affected_assets.join(', ') || '—'}</td>
                    <td>
                      <span
                        className={`status-pill ${
                          b.certin_overdue ? 'status-revoked' : 'status-online'
                        }`}
                      >
                        {b.status === 'closed' || b.status === 'board_notified' || b.status === 'principals_notified'
                          ? 'Notified/Done'
                          : formatCountdownSeconds(b.certin_seconds_remaining)}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`status-pill ${
                          b.dpb_overdue ? 'status-revoked' : 'status-online'
                        }`}
                      >
                        {b.board_notified_at || b.status === 'closed'
                          ? 'Notified/Done'
                          : formatCountdownSeconds(b.dpb_seconds_remaining)}
                      </span>
                    </td>
                    {canMutate ? (
                      <td>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => {
                            setEditBreach(b);
                            setEbStatus(b.status);
                            setEbNotes(b.notes || '');
                          }}
                        >
                          Update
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

      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <h2>Data Principal Rights &amp; Consent Log ({summary.consents.length})</h2>
          {canMutate ? (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setNewConsentOpen(true)}
            >
              Log Rights Request
            </button>
          ) : null}
        </div>
        {summary.consents.length === 0 ? (
          <EmptyState
            title="No consent or rights requests logged"
            description="Track access, correction, erasure, and grievance requests with due dates."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Principal Ref</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Due</th>
                  {canMutate ? <th>Update Status</th> : null}
                </tr>
              </thead>
              <tbody>
                {summary.consents.map((c) => (
                  <tr key={c.id}>
                    <td className="mono">{c.id}</td>
                    <td className="mono">{c.principal_ref}</td>
                    <td className="mono">{c.request_type}</td>
                    <td>
                      <span
                        className={`status-pill ${c.sla_overdue ? 'status-revoked' : ''}`}
                      >
                        {c.status}
                        {c.sla_overdue ? ' (OVERDUE)' : ''}
                      </span>
                    </td>
                    <td>
                      <Timestamp value={c.due_at} />
                    </td>
                    {canMutate ? (
                      <td>
                        <select
                          aria-label={`Status for ${c.id}`}
                          value={c.status}
                          onChange={(e) => handleUpdateConsentStatus(c.id, e.target.value)}
                        >
                          <option value="open">open</option>
                          <option value="in_progress">in_progress</option>
                          <option value="fulfilled">fulfilled</option>
                          <option value="rejected">rejected</option>
                        </select>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {newBreachOpen ? (
        <div className="modal-backdrop" onClick={() => setNewBreachOpen(false)}>
          <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Log Personal Data Breach Candidate</h2>
              <button type="button" className="btn btn-ghost" onClick={() => setNewBreachOpen(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={handleCreateBreach} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="dpdp-b-title">Title</label>
                <input
                  id="dpdp-b-title"
                  required
                  value={bTitle}
                  onChange={(e) => setBTitle(e.target.value)}
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="dpdp-b-sev">Severity</label>
                  <select
                    id="dpdp-b-sev"
                    value={bSev}
                    onChange={(e) => setBSev(e.target.value as Severity)}
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="dpdp-b-cnt">Affected Principals</label>
                  <input
                    id="dpdp-b-cnt"
                    type="number"
                    min={0}
                    value={bPrincipals}
                    onChange={(e) => setBPrincipals(Math.max(0, Number(e.target.value) || 0))}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="dpdp-b-assets">Affected Assets (comma-separated)</label>
                <input
                  id="dpdp-b-assets"
                  value={bAssets}
                  onChange={(e) => setBAssets(e.target.value)}
                  placeholder="hr-db-01"
                />
              </div>
              <div className="field">
                <label htmlFor="dpdp-b-cats">Data Categories</label>
                <input
                  id="dpdp-b-cats"
                  value={bCats}
                  onChange={(e) => setBCats(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="dpdp-b-desc">Description</label>
                <textarea
                  id="dpdp-b-desc"
                  rows={3}
                  value={bDesc}
                  onChange={(e) => setBDesc(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Create Breach Record
              </button>
            </form>
          </div>
        </div>
      ) : null}

      {editBreach ? (
        <div className="modal-backdrop" onClick={() => setEditBreach(null)}>
          <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Update Breach: {editBreach.id}</h2>
              <button type="button" className="btn btn-ghost" onClick={() => setEditBreach(null)}>
                ✕
              </button>
            </div>
            <form onSubmit={handleUpdateBreach} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="eb-status">Workflow Stage</label>
                <select
                  id="eb-status"
                  value={ebStatus}
                  onChange={(e) => setEbStatus(e.target.value)}
                >
                  <option value="detected">detected</option>
                  <option value="assessed">assessed</option>
                  <option value="board_notified">board_notified</option>
                  <option value="principals_notified">principals_notified</option>
                  <option value="closed">closed</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="eb-notes">Notification / Assessment Notes</label>
                <textarea
                  id="eb-notes"
                  rows={3}
                  value={ebNotes}
                  onChange={(e) => setEbNotes(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Save Breach Update
              </button>
            </form>
          </div>
        </div>
      ) : null}

      {newConsentOpen ? (
        <div className="modal-backdrop" onClick={() => setNewConsentOpen(false)}>
          <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Log Data Principal Rights Request</h2>
              <button type="button" className="btn btn-ghost" onClick={() => setNewConsentOpen(false)}>
                ✕
              </button>
            </div>
            <form onSubmit={handleCreateConsent} className="modal-body stack-md">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="c-ref">Principal Reference</label>
                  <input
                    id="c-ref"
                    required
                    value={cRef}
                    onChange={(e) => setCRef(e.target.value)}
                    placeholder="user-1042"
                  />
                </div>
                <div className="field">
                  <label htmlFor="c-type">Request Type</label>
                  <select id="c-type" value={cType} onChange={(e) => setCType(e.target.value)}>
                    <option value="access">access</option>
                    <option value="correction">correction</option>
                    <option value="erasure">erasure</option>
                    <option value="grievance">grievance</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="c-purpose">Purpose</label>
                  <input
                    id="c-purpose"
                    value={cPurpose}
                    onChange={(e) => setCPurpose(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="c-due">Due (days)</label>
                  <input
                    id="c-due"
                    type="number"
                    min={1}
                    max={365}
                    value={cDueDays}
                    onChange={(e) => setCDueDays(Number(e.target.value) || 30)}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="c-det">Details</label>
                <textarea
                  id="c-det"
                  rows={2}
                  value={cDetails}
                  onChange={(e) => setCDetails(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Log Request
              </button>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function CertinTab({ isAdmin, refreshTick }: { isAdmin: boolean; refreshTick: number }) {
  const [summary, setSummary] = useState<CertinSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [retDays, setRetDays] = useState(180);
  const [hotDays, setHotDays] = useState(30);
  const [warmDays, setWarmDays] = useState(150);
  const [archiveEnabled, setArchiveEnabled] = useState(false);
  const [enforceProof, setEnforceProof] = useState<RetentionEnforceProof | null>(null);
  const [auditProof, setAuditProof] = useState<AuditChainProof | null>(null);
  const [reportFormat, setReportFormat] = useState<'json' | 'markdown' | 'html'>('markdown');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getCertinSummary();
      setSummary(res);
      setRetDays(res.retention.retention_days);
      setHotDays(res.retention.hot_days);
      setWarmDays(res.retention.warm_days);
      setArchiveEnabled(res.retention.archive_enabled);
      setAuditProof(res.audit_proof);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load CERT-In summary.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  async function handleSaveRetention(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    try {
      await api.updateRetention({
        retention_days: retDays,
        hot_days: hotDays,
        warm_days: warmDays,
        archive_enabled: archiveEnabled,
      });
      setMsg(`Retention policy updated to ${retDays} days.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update retention policy.');
    }
  }

  async function handleEnforceRetention() {
    setError(null);
    try {
      const proof = await api.enforceRetention();
      setEnforceProof(proof);
      setMsg(`Retention enforced: pruned ${proof.pruned_events} expired event(s), audit logs preserved.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to enforce retention.');
    }
  }

  async function handleVerifyAudit() {
    setError(null);
    try {
      const proof = await api.getCertinAuditProof();
      setAuditProof(proof);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Audit chain check failed.');
    }
  }

  async function handleDownloadReport(targetId: string, category?: string) {
    setError(null);
    try {
      const { blob, filename } = await api.downloadCertinReport(targetId, reportFormat, category);
      triggerBlobDownload(blob, filename);
      setMsg(`Downloaded ${filename}.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'CERT-In report export failed.');
    }
  }

  if (loading && !summary) return <SkeletonRows rows={6} />;
  if (error && !summary) return <ErrorState message={error} onRetry={load} />;
  if (!summary) return null;

  const checklistItems = summary.checklist.items ?? [];

  return (
    <div className="stack-lg">
      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {msg ? <div className="token-box">{msg}</div> : null}

      <div className="health-summary-row">
        <div className="health-stat">
          <span className="muted small-meta">180d Retention Compliant</span>
          <strong>
            {summary.retention.compliant ? 'YES' : 'NO'} ({summary.retention.retention_days}d)
          </strong>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">Required Log Sources</span>
          <strong>{summary.checklist.required_completeness_percent}%</strong>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">NTP Clock Sync</span>
          <strong>{summary.ntp.status}</strong>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">Audit Hash-Chain</span>
          <strong>{auditProof?.valid ? 'Verified' : 'Tampered'}</strong>
        </div>
      </div>

      <div className="grid-2">
        <section className="panel stack-md">
          <h2>180-Day Retention Policy &amp; Proof</h2>
          <form onSubmit={handleSaveRetention} className="stack-md">
            <div className="grid-2">
              <div className="field">
                <label htmlFor="ret-days">Retention Days (min 180)</label>
                <input
                  id="ret-days"
                  type="number"
                  min={1}
                  max={3650}
                  disabled={!isAdmin}
                  value={retDays}
                  onChange={(e) => setRetDays(Number(e.target.value) || 180)}
                />
              </div>
              <div className="field">
                <label htmlFor="ret-hot">Hot / Warm (days)</label>
                <div className="row-actions">
                  <input
                    id="ret-hot"
                    type="number"
                    min={0}
                    disabled={!isAdmin}
                    value={hotDays}
                    onChange={(e) => setHotDays(Number(e.target.value) || 0)}
                  />
                  <input
                    aria-label="Warm days"
                    type="number"
                    min={0}
                    disabled={!isAdmin}
                    value={warmDays}
                    onChange={(e) => setWarmDays(Number(e.target.value) || 0)}
                  />
                </div>
              </div>
            </div>
            <div className="field checkbox-field">
              <label htmlFor="ret-arch">
                <input
                  id="ret-arch"
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={archiveEnabled}
                  onChange={(e) => setArchiveEnabled(e.target.checked)}
                />{' '}
                Archive cold logs prior to pruning
              </label>
            </div>
            {isAdmin ? (
              <div className="row-actions wrap">
                <button type="submit" className="btn btn-primary btn-sm">
                  Save Retention Policy
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleEnforceRetention}
                >
                  Enforce &amp; Generate Proof
                </button>
              </div>
            ) : null}
          </form>
          {enforceProof ? (
            <div className="token-box stack-xs small-meta">
              <strong>Enforcement Proof</strong>
              <div>
                Pruned events: {enforceProof.pruned_events} · Retained: {enforceProof.retained_events} ·
                Audit logs preserved: {String(enforceProof.audit_logs_preserved)}
              </div>
              <div className="muted">
                Enforced at <Timestamp value={enforceProof.enforced_at} />
              </div>
            </div>
          ) : null}
        </section>

        <section className="panel stack-md">
          <div className="panel-head" style={{ marginBottom: 0 }}>
            <h2>SHA-256 Tamper-Evident Audit Proof</h2>
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleVerifyAudit}>
              Verify Chain Now
            </button>
          </div>
          {auditProof ? (
            <dl className="kv-grid">
              <dt>Chain Integrity</dt>
              <dd>
                <span className={`status-pill ${auditProof.valid ? 'status-online' : 'status-revoked'}`}>
                  {auditProof.valid ? 'VALID' : 'TAMPERED'}
                </span>
              </dd>
              <dt>Entries Checked</dt>
              <dd className="mono">{auditProof.checked_entries}</dd>
              <dt>SQLite Triggers</dt>
              <dd>{auditProof.triggers_present ? 'Append-only triggers active' : 'Missing'}</dd>
              <dt>Head Hash</dt>
              <dd className="mono break-all">{auditProof.head_hash || '—'}</dd>
            </dl>
          ) : null}
          <hr style={{ borderColor: 'var(--border)', width: '100%' }} />
          <h3>NTP Clock-Skew Summary</h3>
          <p className="muted small-meta">{summary.ntp.ntp_recommendation}</p>
          <div className="small-meta mono">
            Skewed events: {summary.ntp.clock_skew_events} · Affected devices:{' '}
            {summary.ntp.affected_devices_count}
          </div>
        </section>
      </div>

      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <h2>6-Hour Incident Reporting Tracker ({summary.reporting_tracker.length})</h2>
          <select
            aria-label="CERT-In report export format"
            value={reportFormat}
            onChange={(e) => setReportFormat(e.target.value as 'json' | 'markdown' | 'html')}
          >
            <option value="markdown">Markdown (.md)</option>
            <option value="html">HTML (.html)</option>
            <option value="json">JSON (.json)</option>
          </select>
        </div>
        {summary.reporting_tracker.length === 0 ? (
          <EmptyState
            title="No active reportable incidents or breaches"
            description="Open incidents and DPDP personal-data breaches appear here with a 6-hour CERT-In countdown."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Title</th>
                  <th>Category</th>
                  <th>6h Countdown</th>
                  <th>Export</th>
                </tr>
              </thead>
              <tbody>
                {summary.reporting_tracker.map((item) => (
                  <tr key={`${item.target_type}:${item.id}`}>
                    <td className="mono">
                      {item.target_type}:{item.id}
                    </td>
                    <td className="cell-title">{item.title}</td>
                    <td className="mono">{item.certin_category || '—'}</td>
                    <td>
                      <span
                        className={`status-pill ${
                          item.overdue ? 'status-revoked' : 'status-delayed'
                        }`}
                      >
                        {formatCountdownSeconds(item.seconds_remaining)}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-primary btn-xs"
                        onClick={() => handleDownloadReport(item.id, item.certin_category)}
                      >
                        Export {reportFormat.toUpperCase()}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel stack-md">
        <h2>CERT-In Log-Source Completeness Checklist</h2>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Required</th>
                <th>Status</th>
                <th>Events</th>
                <th>Devices</th>
                <th>Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {checklistItems.map((item) => (
                <tr key={item.key}>
                  <td>
                    <div className="cell-title">{item.label}</div>
                    <div className="mono small-meta muted">{item.key}</div>
                  </td>
                  <td>{item.required_by_certin ? 'Required' : 'Optional'}</td>
                  <td>
                    <span
                      className={`status-pill ${
                        item.status === 'present'
                          ? 'status-online'
                          : item.status === 'stale'
                            ? 'status-delayed'
                            : 'status-revoked'
                      }`}
                    >
                      {item.status}
                    </span>
                  </td>
                  <td className="mono">{item.event_count}</td>
                  <td className="mono">{item.device_count}</td>
                  <td>
                    <Timestamp value={item.last_seen} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
