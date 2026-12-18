import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { DeviceStatusBadge, EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { DeviceRecord, DeviceType, EnrolmentTokenResponse, UserRole } from '../types';
import { canMutateAdmin } from '../utils/format';

export function DevicesPage({
  userRole,
  refreshTick,
  onInspectDeviceLogs,
}: {
  userRole: UserRole;
  refreshTick: number;
  onInspectDeviceLogs: (deviceId: string) => void;
}) {
  const [items, setItems] = useState<DeviceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [showAddModal, setShowAddModal] = useState(false);
  const [deviceType, setDeviceType] = useState<DeviceType>('server');
  const [isCrownJewel, setIsCrownJewel] = useState(false);
  const [minting, setMinting] = useState(false);
  const [tokenResult, setTokenResult] = useState<EnrolmentTokenResponse | null>(null);
  const [copied, setCopied] = useState(false);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [actionNote, setActionNote] = useState<string | null>(null);

  const isAdmin = canMutateAdmin(userRole);

  const loadDevices = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDevices();
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load devices.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDevices();
  }, [loadDevices, refreshTick]);

  async function handleMintToken(e: FormEvent) {
    e.preventDefault();
    setMinting(true);
    setActionError(null);
    setCopied(false);
    try {
      const res = await api.createDeviceToken({
        device_type: deviceType,
        is_crown_jewel: isCrownJewel,
        ttl_seconds: 3600,
      });
      setTokenResult(res);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to generate enrolment token.');
    } finally {
      setMinting(false);
    }
  }

  async function handleRevoke(deviceId: string) {
    setActionError(null);
    setActionNote(null);
    try {
      await api.revokeDevice(deviceId);
      setConfirmRevokeId(null);
      await loadDevices();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to revoke device.');
    }
  }

  async function handleDelete(deviceId: string) {
    setActionError(null);
    setActionNote(null);
    setDeleting(true);
    try {
      const res = await api.deleteDevice(deviceId);
      const p = res.purged;
      setConfirmDeleteId(null);
      await loadDevices();
      setActionNote(
        `Deleted ${p.hostname ?? deviceId}: purged ${p.events} events, ${p.alerts} alerts, ${p.incidents} incidents.`,
      );
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to delete device.');
    } finally {
      setDeleting(false);
    }
  }

  async function copyToken() {
    if (!tokenResult) return;
    try {
      await navigator.clipboard.writeText(tokenResult.token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Devices</h1>
          <p className="muted">Enrolled endpoints, client certificate status, and heartbeat telemetry.</p>
        </div>
        {isAdmin ? (
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setTokenResult(null);
              setActionError(null);
              setShowAddModal(true);
            }}
          >
            Add device
          </button>
        ) : null}
      </div>

      {actionError ? (
        <div className="form-error" role="alert">
          {actionError}
        </div>
      ) : null}

      {actionNote ? (
        <div className="form-note" role="status">
          {actionNote}
        </div>
      ) : null}

      <section className="panel">
        {loading && items.length === 0 ? (
          <SkeletonRows rows={5} />
        ) : error ? (
          <ErrorState message={error} onRetry={loadDevices} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No enrolled devices yet"
            description="Generate a single-use enrolment token and run the agent enrolment command on a Linux or Windows host."
            action={
              isAdmin ? (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    setTokenResult(null);
                    setShowAddModal(true);
                  }}
                >
                  Add device
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name / Hostname</th>
                  <th>OS</th>
                  <th>Type</th>
                  <th>Agent Version</th>
                  <th>Last Seen</th>
                  <th>Status</th>
                  <th>Events / min</th>
                  {isAdmin ? <th>Actions</th> : null}
                </tr>
              </thead>
              <tbody>
                {items.map((dev) => (
                  <tr key={dev.id}>
                    <td>
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => onInspectDeviceLogs(dev.id)}
                      >
                        {dev.hostname}
                      </button>
                      <div className="badge-row">
                        <span className="muted mono small-meta">{dev.id}</span>
                        {dev.is_crown_jewel ? <span className="flag-pill">Crown Jewel</span> : null}
                      </div>
                    </td>
                    <td className="mono">{dev.os}</td>
                    <td className="mono">{dev.device_type}</td>
                    <td className="mono">{dev.agent_version || '—'}</td>
                    <td>
                      <Timestamp value={dev.last_seen} />
                    </td>
                    <td>
                      <DeviceStatusBadge status={dev.status} />
                    </td>
                    <td>{dev.events_per_minute.toFixed(1)}</td>
                    {isAdmin ? (
                      <td>
                        {confirmDeleteId === dev.id ? (
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              onClick={() => handleDelete(dev.id)}
                              disabled={deleting}
                            >
                              {deleting ? 'Deleting…' : 'Confirm Delete + purge logs'}
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => setConfirmDeleteId(null)}
                              disabled={deleting}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : confirmRevokeId === dev.id ? (
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              onClick={() => handleRevoke(dev.id)}
                            >
                              Confirm Revoke
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => setConfirmRevokeId(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="row-actions">
                            {dev.revoked ? (
                              <span className="muted">Revoked</span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-secondary btn-xs"
                                onClick={() => {
                                  setConfirmDeleteId(null);
                                  setConfirmRevokeId(dev.id);
                                }}
                              >
                                Revoke
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              onClick={() => {
                                setConfirmRevokeId(null);
                                setConfirmDeleteId(dev.id);
                              }}
                              title="Permanently delete this device and all of its logs"
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {showAddModal ? (
        <div className="modal-backdrop" onClick={() => setShowAddModal(false)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Add device enrolment token"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Add Device — One-Time Enrolment Token</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setShowAddModal(false)}
              >
                ✕
              </button>
            </div>

            <div className="modal-body stack-md">
              <form onSubmit={handleMintToken} className="stack-md">
                <div className="grid-2">
                  <div className="field">
                    <label htmlFor="dev-type">Device type</label>
                    <select
                      id="dev-type"
                      value={deviceType}
                      onChange={(e) => setDeviceType(e.target.value as DeviceType)}
                    >
                      <option value="server">Server (5m heartbeat SLA)</option>
                      <option value="laptop">Laptop (24h heartbeat SLA)</option>
                      <option value="phone">Phone (24h heartbeat SLA)</option>
                    </select>
                  </div>
                  <div className="field checkbox-field">
                    <label htmlFor="dev-cj">
                      <input
                        id="dev-cj"
                        type="checkbox"
                        checked={isCrownJewel}
                        onChange={(e) => setIsCrownJewel(e.target.checked)}
                      />{' '}
                      Crown-jewel asset (+1 alert severity escalation)
                    </label>
                  </div>
                </div>
                <div className="row-actions">
                  <button type="submit" className="btn btn-primary" disabled={minting}>
                    {minting ? 'Generating...' : 'Generate 1-hour Token'}
                  </button>
                </div>
              </form>

              {tokenResult ? (
                <div className="stack-md">
                  <div className="token-box">
                    <div className="token-header">
                      <strong>One-time token (single use)</strong>
                      <button type="button" className="btn btn-secondary btn-xs" onClick={copyToken}>
                        {copied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                    <pre className="mono-raw">{tokenResult.token}</pre>
                    <div className="muted small-meta">
                      Expires: <Timestamp value={tokenResult.expires_at} />
                    </div>
                  </div>

                  <div className="stack-xs">
                    <h3>Linux — install as a service (starts at boot, auto-restarts)</h3>
                    <pre className="mono-raw">{`sudo sh run.sh -install -server "https://<SIEM_SERVER>:8443" "${tokenResult.token}"`}</pre>
                  </div>

                  <div className="stack-xs">
                    <h3>Windows — install as a service (Elevated PowerShell)</h3>
                    <pre className="mono-raw">{`.\\siem-forwarder.exe -install -server "https://<SIEM_SERVER>:8443" "${tokenResult.token}"`}</pre>
                  </div>

                  <div className="stack-xs">
                    <h3>macOS &amp; Android managed endpoints</h3>
                    <pre className="mono-raw">{`# macOS: enroll.sh (OS=macos) + unified log stream to /var/log/siem-agent/unified.ndjson\n# Android: DPC DeviceAdminReceiver -> SecurityLogging -> mTLS /v1/ingest`}</pre>
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
