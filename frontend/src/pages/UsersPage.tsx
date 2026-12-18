import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type { UserRecord, UserRole } from '../types';
import { canMutateAdmin, isMsspRole } from '../utils/format';

const BASE_ROLES: UserRole[] = ['admin', 'analyst', 'auditor', 'tenant_admin', 'tenant_viewer'];
const MSSP_ROLE_OPTIONS: UserRole[] = ['mssp_admin', 'mssp_analyst'];

interface Credentials {
  username: string;
  totp_secret: string;
  totp_uri: string;
  kind: 'created' | 'mfa-reset';
}

export function UsersPage({ userRole, refreshTick }: { userRole: UserRole; refreshTick: number }) {
  const [items, setItems] = useState<UserRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [showAdd, setShowAdd] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [saving, setSaving] = useState(false);

  const [credentials, setCredentials] = useState<Credentials | null>(null);
  const [pwTarget, setPwTarget] = useState<string | null>(null);
  const [pwValue, setPwValue] = useState('');
  const [confirmDeleteUser, setConfirmDeleteUser] = useState<string | null>(null);
  const [busyUser, setBusyUser] = useState<string | null>(null);

  const isAdmin = canMutateAdmin(userRole);
  const roleOptions = isMsspRole(userRole) ? [...BASE_ROLES, ...MSSP_ROLE_OPTIONS] : BASE_ROLES;

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getUsers();
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load users.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers, refreshTick]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setActionError(null);
    try {
      const res = await api.createUser({
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
      });
      setCredentials({
        username: res.user.username,
        totp_secret: res.totp_secret ?? '',
        totp_uri: res.totp_uri ?? '',
        kind: 'created',
      });
      setShowAdd(false);
      setNewUsername('');
      setNewPassword('');
      setNewRole('analyst');
      await loadUsers();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to create user.');
    } finally {
      setSaving(false);
    }
  }

  async function handleRoleChange(username: string, role: UserRole) {
    setActionError(null);
    setBusyUser(username);
    try {
      await api.updateUser(username, { role });
      await loadUsers();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to change role.');
      await loadUsers();
    } finally {
      setBusyUser(null);
    }
  }

  async function handleResetPassword(e: FormEvent) {
    e.preventDefault();
    if (!pwTarget) return;
    setBusyUser(pwTarget);
    setActionError(null);
    try {
      await api.updateUser(pwTarget, { password: pwValue });
      setPwTarget(null);
      setPwValue('');
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to reset password.');
    } finally {
      setBusyUser(null);
    }
  }

  async function handleResetMfa(username: string) {
    setActionError(null);
    setBusyUser(username);
    try {
      const res = await api.updateUser(username, { reset_mfa: true });
      setCredentials({
        username,
        totp_secret: res.totp_secret ?? '',
        totp_uri: res.totp_uri ?? '',
        kind: 'mfa-reset',
      });
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to reset MFA.');
    } finally {
      setBusyUser(null);
    }
  }

  async function handleDelete(username: string) {
    setActionError(null);
    setBusyUser(username);
    try {
      await api.deleteUser(username);
      setConfirmDeleteUser(null);
      await loadUsers();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to delete user.');
    } finally {
      setBusyUser(null);
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Users</h1>
          <p className="muted">Dashboard accounts, roles, and MFA. New accounts require TOTP enrolment.</p>
        </div>
        {isAdmin ? (
          <button type="button" className="btn btn-primary" onClick={() => { setActionError(null); setShowAdd(true); }}>
            Add user
          </button>
        ) : null}
      </div>

      {actionError ? (
        <div className="form-error" role="alert">
          {actionError}
        </div>
      ) : null}

      {credentials ? (
        <section className="panel stack-sm">
          <div className="token-header">
            <strong>
              {credentials.kind === 'created' ? 'Account created' : 'MFA reset'} — share the MFA secret once with{' '}
              <span className="mono">{credentials.username}</span>
            </strong>
            <button type="button" className="btn btn-ghost btn-xs" onClick={() => setCredentials(null)}>
              Dismiss
            </button>
          </div>
          <p className="muted small-meta">
            Add this to an authenticator app. It is shown only now and is never stored in readable form.
          </p>
          <pre className="mono-raw">{`Secret: ${credentials.totp_secret}\n${credentials.totp_uri}`}</pre>
        </section>
      ) : null}

      <section className="panel">
        {loading && items.length === 0 ? (
          <SkeletonRows rows={4} />
        ) : error ? (
          <ErrorState message={error} onRetry={loadUsers} />
        ) : items.length === 0 ? (
          <EmptyState title="No users" description="Add a dashboard account to get started." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Tenant</th>
                  <th>Role</th>
                  <th>Lockout</th>
                  {isAdmin ? <th>Actions</th> : null}
                </tr>
              </thead>
              <tbody>
                {items.map((u) => (
                  <tr key={u.username}>
                    <td className="mono">{u.username}</td>
                    <td className="mono">{u.tenant_id}</td>
                    <td>
                      {isAdmin ? (
                        <select
                          value={u.role}
                          disabled={busyUser === u.username}
                          onChange={(e) => handleRoleChange(u.username, e.target.value as UserRole)}
                          aria-label={`Role for ${u.username}`}
                        >
                          {(roleOptions.includes(u.role) ? roleOptions : [u.role, ...roleOptions]).map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="mono">{u.role}</span>
                      )}
                    </td>
                    <td>
                      {u.locked_until ? (
                        <span className="flag-pill">
                          Locked until <Timestamp value={u.locked_until} />
                        </span>
                      ) : (
                        <span className="muted">{u.failed_attempts} failed</span>
                      )}
                    </td>
                    {isAdmin ? (
                      <td>
                        {confirmDeleteUser === u.username ? (
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              disabled={busyUser === u.username}
                              onClick={() => handleDelete(u.username)}
                            >
                              Confirm Delete
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => setConfirmDeleteUser(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              disabled={busyUser === u.username}
                              onClick={() => { setActionError(null); setPwValue(''); setPwTarget(u.username); }}
                            >
                              Reset password
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              disabled={busyUser === u.username}
                              onClick={() => handleResetMfa(u.username)}
                            >
                              Reset MFA
                            </button>
                            <button
                              type="button"
                              className="btn btn-danger btn-xs"
                              onClick={() => setConfirmDeleteUser(u.username)}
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

      {showAdd ? (
        <div className="modal-backdrop" onClick={() => setShowAdd(false)}>
          <div className="modal" role="dialog" aria-modal="true" aria-label="Add user" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Add User</h2>
              <button type="button" className="btn btn-ghost" aria-label="Close" onClick={() => setShowAdd(false)}>
                ✕
              </button>
            </div>
            <div className="modal-body">
              <form onSubmit={handleCreate} className="stack-md">
                <div className="field">
                  <label htmlFor="u-name">Username</label>
                  <input id="u-name" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required autoComplete="off" />
                </div>
                <div className="field">
                  <label htmlFor="u-pass">Temporary password (min 8 chars)</label>
                  <input id="u-pass" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required minLength={8} autoComplete="new-password" />
                </div>
                <div className="field">
                  <label htmlFor="u-role">Role</label>
                  <select id="u-role" value={newRole} onChange={(e) => setNewRole(e.target.value as UserRole)}>
                    {roleOptions.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="row-actions">
                  <button type="submit" className="btn btn-primary" disabled={saving}>
                    {saving ? 'Creating…' : 'Create user'}
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={() => setShowAdd(false)}>
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      ) : null}

      {pwTarget ? (
        <div className="modal-backdrop" onClick={() => setPwTarget(null)}>
          <div className="modal" role="dialog" aria-modal="true" aria-label="Reset password" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Reset password — {pwTarget}</h2>
              <button type="button" className="btn btn-ghost" aria-label="Close" onClick={() => setPwTarget(null)}>
                ✕
              </button>
            </div>
            <div className="modal-body">
              <form onSubmit={handleResetPassword} className="stack-md">
                <div className="field">
                  <label htmlFor="u-newpass">New password (min 8 chars)</label>
                  <input id="u-newpass" type="password" value={pwValue} onChange={(e) => setPwValue(e.target.value)} required minLength={8} autoComplete="new-password" />
                </div>
                <div className="row-actions">
                  <button type="submit" className="btn btn-primary" disabled={busyUser === pwTarget}>
                    Set password
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={() => setPwTarget(null)}>
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
