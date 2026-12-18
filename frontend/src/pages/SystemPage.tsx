import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { SetupWizardState, SystemHealthResponse, UserRole } from '../types';
import { canMutateAdmin, formatBytes } from '../utils/format';

type SystemTab = 'health' | 'wizard';

const AVAILABLE_WIZARD_SOURCES = [
  'linux.journald',
  'linux.auditd',
  'windows.eventlog',
  'firewall',
  'network',
  'vpn',
  'iam',
  'cloud',
];

export function SystemPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [tab, setTab] = useState<SystemTab>('health');
  const isAdmin = canMutateAdmin(userRole);

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>One-Server Health &amp; Setup Wizard</h1>
          <p className="muted">
            Operational health telemetry (disk, memory, SQLite latency, ingest rate, CA/mTLS, NTP) and first-run onboarding wizard.
          </p>
        </div>
        <div className="segmented" role="tablist" aria-label="System views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'health'}
            className={`seg-btn ${tab === 'health' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('health')}
          >
            System Health
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'wizard'}
            className={`seg-btn ${tab === 'wizard' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('wizard')}
          >
            Setup Wizard
          </button>
        </div>
      </div>

      {tab === 'health' ? <HealthTab refreshTick={refreshTick} /> : null}
      {tab === 'wizard' ? <WizardTab isAdmin={isAdmin} refreshTick={refreshTick} /> : null}
    </div>
  );
}

function HealthTab({ refreshTick }: { refreshTick: number }) {
  const [health, setHealth] = useState<SystemHealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setHealth(await api.getSystemHealth());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load system health.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  if (loading && !health) return <SkeletonRows rows={6} />;
  if (error && !health) return <ErrorState message={error} onRetry={load} />;
  if (!health) return null;

  return (
    <div className="stack-lg">
      <section className="panel">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div className="row-actions">
            <h2>Overall Node Status</h2>
            <span
              className={`status-pill ${
                health.status === 'healthy' ? 'status-online' : 'status-revoked'
              }`}
            >
              {health.status.toUpperCase()}
            </span>
          </div>
          <span className="muted small-meta">
            Checked: <Timestamp value={health.checked_at} />
          </span>
        </div>
      </section>

      <div className="health-summary-row">
        <div className="health-stat">
          <span className="muted small-meta">Disk Used</span>
          <strong>{health.disk.used_percent}%</strong>
          <span className="muted small-meta">
            {formatBytes(health.disk.free_bytes)} free / {formatBytes(health.disk.total_bytes)}
          </span>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">Memory Used</span>
          <strong>
            {health.memory.used_percent !== null ? `${health.memory.used_percent}%` : '—'}
          </strong>
          <span className="muted small-meta">
            {formatBytes(health.memory.available_bytes)} avail
          </span>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">SQLite DB ({health.database.mode})</span>
          <strong>{health.database.query_latency_ms} ms</strong>
          <span className="muted small-meta">{formatBytes(health.database.size_bytes)}</span>
        </div>
        <div className="health-stat">
          <span className="muted small-meta">Ingest (24h)</span>
          <strong>{health.ingest.events_24h.toLocaleString()}</strong>
          <span className="muted small-meta">
            {health.ingest.events_per_minute_24h} ev/min · {health.ingest.dead_letters_count} DLQ
          </span>
        </div>
      </div>

      <div className="grid-2">
        <section className="panel stack-md">
          <h2>Ingest, Devices &amp; CA mTLS</h2>
          <dl className="kv-grid">
            <dt>Total Stored Events</dt>
            <dd className="mono">{health.ingest.total_events.toLocaleString()}</dd>
            <dt>Open Alerts</dt>
            <dd className="mono">{health.ingest.open_alerts}</dd>
            <dt>Enrolled Devices</dt>
            <dd className="mono">
              {health.devices.total} (Online {health.devices.by_status.Online ?? 0}, Delayed{' '}
              {health.devices.by_status.Delayed ?? 0}, Offline {health.devices.by_status.Offline ?? 0})
            </dd>
            <dt>mTLS Enforcement</dt>
            <dd>{health.ca_mtls.mtls_enforced ? 'Enforced' : 'Handled by reverse proxy'}</dd>
            <dt>Active Device Certs</dt>
            <dd className="mono">
              {health.ca_mtls.active_device_certs} ({health.ca_mtls.expiring_soon_certs} expiring
              &le;30d)
            </dd>
          </dl>
        </section>

        <section className="panel stack-md">
          <h2>Compliance Subsystems</h2>
          <dl className="kv-grid">
            <dt>Retention Policy</dt>
            <dd>
              <span
                className={`status-pill ${
                  health.retention.compliant ? 'status-online' : 'status-revoked'
                }`}
              >
                {health.retention.retention_days}d ({health.retention.compliant ? 'Compliant' : 'Below 180d'})
              </span>
            </dd>
            <dt>Last Retention Run</dt>
            <dd>
              <Timestamp value={health.retention.last_enforced_at} />
            </dd>
            <dt>NTP Sync</dt>
            <dd>
              {health.ntp.status} ({health.ntp.clock_skew_events} skewed event(s))
            </dd>
            <dt>Audit Hash Chain</dt>
            <dd>
              <span
                className={`status-pill ${
                  health.audit_chain.valid ? 'status-online' : 'status-revoked'
                }`}
              >
                {health.audit_chain.valid ? 'Verified' : 'Tampered'}
              </span>{' '}
              ({health.audit_chain.checked_entries} entries)
            </dd>
          </dl>
        </section>
      </div>
    </div>
  );
}

function WizardTab({ isAdmin, refreshTick }: { isAdmin: boolean; refreshTick: number }) {
  const [wizard, setWizard] = useState<SetupWizardState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [selectedSources, setSelectedSources] = useState<string[]>([]);
  const [orgName, setOrgName] = useState('');
  const [dpoName, setDpoName] = useState('');
  const [dpoEmail, setDpoEmail] = useState('');
  const [retentionDays, setRetentionDays] = useState(180);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getSetupWizard();
      setWizard(res);
      setSelectedSources(res.selected_sources);
      setOrgName(res.fiduciary.organization_name || '');
      setDpoName(res.fiduciary.dpo_name || '');
      setDpoEmail(res.fiduciary.dpo_email || '');
      setRetentionDays(res.retention_days);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load setup wizard.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshTick]);

  function toggleSource(key: string) {
    setSelectedSources((prev) =>
      prev.includes(key) ? prev.filter((s) => s !== key) : [...prev, key],
    );
  }

  async function handleSaveWizard(e: FormEvent, markComplete: boolean) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    try {
      const res = await api.updateSetupWizard({
        selected_sources: selectedSources,
        fiduciary: {
          organization_name: orgName.trim(),
          dpo_name: dpoName.trim(),
          dpo_email: dpoEmail.trim(),
        },
        retention_days: retentionDays,
        completed: markComplete,
        current_step: markComplete ? 3 : 2,
      });
      setWizard(res);
      setMsg(markComplete ? 'Setup wizard marked complete.' : 'Setup progress saved.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save setup wizard.');
    }
  }

  async function copySnippet(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Clipboard API may be unavailable in non-HTTPS test environments
    }
  }

  if (loading && !wizard) return <SkeletonRows rows={6} />;
  if (error && !wizard) return <ErrorState message={error} onRetry={load} />;
  if (!wizard) return null;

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
          <h2>First-Run Readiness Checklist</h2>
          <span className={`status-pill ${wizard.completed ? 'status-online' : 'status-delayed'}`}>
            {wizard.completed ? 'Setup Completed' : `Step ${wizard.current_step} · In Progress`}
          </span>
        </div>
        <div className="badge-row">
          {(
            [
              ['admin_mfa', 'Admin MFA'],
              ['retention_180d', '180d Retention'],
              ['dpdp_fiduciary', 'DPDP Fiduciary'],
              ['first_device', 'First Device Enrolled'],
              ['alert_channel', 'Notification Channel'],
            ] as Array<[keyof SetupWizardState['auto_checks'], string]>
          ).map(([k, label]) => (
            <span
              key={k}
              className={`status-pill ${wizard.auto_checks[k] ? 'status-online' : 'status-delayed'}`}
            >
              {wizard.auto_checks[k] ? '✓' : '○'} {label}
            </span>
          ))}
        </div>
      </section>

      <form onSubmit={(e) => handleSaveWizard(e, false)} className="panel stack-md">
        <h2>Step 1 &amp; 2: Log Sources, Fiduciary Details &amp; Retention</h2>
        <div className="stack-xs">
          <span className="muted small-meta">Select Log Sources to Onboard</span>
          <div className="badge-row">
            {AVAILABLE_WIZARD_SOURCES.map((src) => {
              const active = selectedSources.includes(src);
              return (
                <button
                  key={src}
                  type="button"
                  disabled={!isAdmin}
                  className={`chip-btn mono small-meta ${active ? 'seg-btn-active' : ''}`}
                  aria-pressed={active}
                  onClick={() => toggleSource(src)}
                >
                  {active ? '✓ ' : ''}
                  {src}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor="wiz-org">Organization / Fiduciary Name</label>
            <input
              id="wiz-org"
              disabled={!isAdmin}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Acme India Pvt Ltd"
            />
          </div>
          <div className="field">
            <label htmlFor="wiz-ret">Retention Days (CERT-In min 180)</label>
            <input
              id="wiz-ret"
              type="number"
              min={1}
              max={3650}
              disabled={!isAdmin}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value) || 180)}
            />
          </div>
        </div>

        <div className="grid-2">
          <div className="field">
            <label htmlFor="wiz-dpo-name">DPO / Point of Contact Name</label>
            <input
              id="wiz-dpo-name"
              disabled={!isAdmin}
              value={dpoName}
              onChange={(e) => setDpoName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="wiz-dpo-email">DPO / Security Contact Email</label>
            <input
              id="wiz-dpo-email"
              disabled={!isAdmin}
              value={dpoEmail}
              onChange={(e) => setDpoEmail(e.target.value)}
              placeholder="dpo@acme.in"
            />
          </div>
        </div>

        {isAdmin ? (
          <div className="row-actions wrap">
            <button type="submit" className="btn btn-secondary btn-sm">
              Save Progress
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={(e) => handleSaveWizard(e, true)}
            >
              Complete Setup Wizard
            </button>
          </div>
        ) : null}
      </form>

      <section className="panel stack-md">
        <h2>Step 3: Safe Agent Onboarding Snippets (mTLS)</h2>
        <div className="grid-2">
          {(
            [
              ['linux_enroll', 'Linux Enrolment'],
              ['linux_ship', 'Linux mTLS Log Shipping'],
              ['windows_enroll', 'Windows PowerShell Enrolment'],
              ['windows_ship', 'Windows EventLog mTLS Shipping'],
            ] as Array<[keyof SetupWizardState['onboarding_snippets'], string]>
          ).map(([key, title]) => (
            <div key={key} className="token-box stack-xs">
              <div className="token-header">
                <strong>{title}</strong>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => copySnippet(key, wizard.onboarding_snippets[key])}
                >
                  {copiedKey === key ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="mono-raw">{wizard.onboarding_snippets[key]}</pre>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
