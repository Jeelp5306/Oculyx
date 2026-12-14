import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EmptyState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  NotificationChannelRecord,
  NotificationChannelType,
  NotificationDeliveryRecord,
  NotificationRuleRecord,
  Severity,
  UserRole,
} from '../types';
import { canMutateAdmin, canMutateAnalyst } from '../utils/format';

export function NotificationsPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [channels, setChannels] = useState<NotificationChannelRecord[]>([]);
  const [rules, setRules] = useState<NotificationRuleRecord[]>([]);
  const [deliveries, setDeliveries] = useState<NotificationDeliveryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState('');

  // Channel form
  const [chName, setChName] = useState('');
  const [chType, setChType] = useState<NotificationChannelType>('telegram');
  const [chEnabled, setChEnabled] = useState(true);
  const [chUrl, setChUrl] = useState('');
  const [chTarget, setChTarget] = useState('');
  const [chSecret, setChSecret] = useState('');

  // Routing rule form
  const [ruleName, setRuleName] = useState('');
  const [ruleChannelId, setRuleChannelId] = useState('');
  const [ruleSevs, setRuleSevs] = useState('critical, high');
  const [ruleTags, setRuleTags] = useState('');
  const [throttleMax, setThrottleMax] = useState(5);
  const [throttleWin, setThrottleWin] = useState(300);

  // Test send form
  const [testTitle, setTestTitle] = useState('Test Critical Alert Notification');
  const [testSev, setTestSev] = useState<Severity>('critical');
  const [testStory, setTestStory] = useState('Simulated escalation test from Hybrid SIEM console.');
  const [testChannelId, setTestChannelId] = useState('');

  const isAdmin = canMutateAdmin(userRole);
  const canMutate = canMutateAnalyst(userRole);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [chRes, rRes, dRes] = await Promise.all([
        api.getNotificationChannels(),
        api.getNotificationRules(),
        api.getNotificationDeliveries({ status: statusFilter || undefined }),
      ]);
      setChannels(chRes.items);
      setRules(rRes.items);
      setDeliveries(dRes.items);
      if (!ruleChannelId && chRes.items.length > 0) {
        setRuleChannelId(chRes.items[0].id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load notification config.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, ruleChannelId]);

  useEffect(() => {
    loadAll();
  }, [loadAll, refreshTick]);

  async function handleCreateChannel(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    const config: Record<string, unknown> = {};
    if (chUrl.trim()) config.url = chUrl.trim();
    if (chType === 'telegram') {
      if (chTarget.trim()) config.chat_id = chTarget.trim();
      if (chSecret.trim()) config.bot_token = chSecret.trim();
    } else if (chType === 'slack') {
      if (chTarget.trim()) config.channel = chTarget.trim();
      if (chSecret.trim()) config.webhook_secret = chSecret.trim();
    } else if (chType === 'email') {
      if (chTarget.trim()) config.to = chTarget.trim();
      if (chSecret.trim()) config.smtp_password = chSecret.trim();
    } else if (chType === 'whatsapp') {
      if (chTarget.trim()) config.to = chTarget.trim();
      if (chSecret.trim()) config.auth_token = chSecret.trim();
    } else if (chSecret.trim()) {
      config.webhook_secret = chSecret.trim();
    }

    try {
      await api.createNotificationChannel({
        name: chName.trim(),
        channel_type: chType,
        enabled: chEnabled,
        config,
      });
      setChName('');
      setChUrl('');
      setChTarget('');
      setChSecret('');
      setMsg('Notification channel saved (secrets encrypted at rest).');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save channel.');
    }
  }

  async function handleDeleteChannel(id: string) {
    setError(null);
    try {
      await api.deleteNotificationChannel(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete channel.');
    }
  }

  async function handleCreateRule(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    try {
      await api.createNotificationRule({
        name: ruleName.trim(),
        channel_id: ruleChannelId,
        enabled: true,
        severities: ruleSevs
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean),
        rule_ids: [],
        asset_tags: ruleTags
          .split(',')
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean),
        throttle_max_count: throttleMax,
        throttle_window_seconds: throttleWin,
      });
      setRuleName('');
      setMsg('Routing rule created.');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create routing rule.');
    }
  }

  async function handleDeleteRule(id: string) {
    setError(null);
    try {
      await api.deleteNotificationRule(id);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete routing rule.');
    }
  }

  async function handleTestSend(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    try {
      const res = await api.sendTestNotification({
        title: testTitle.trim(),
        severity: testSev,
        story: testStory.trim(),
        target_type: 'incident',
        target_id: 'test-notif-001',
        ...(testChannelId ? { channel_id: testChannelId } : {}),
      });
      setMsg(`Dispatched ${res.deliveries.length} notification delivery record(s).`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Test send failed.');
    }
  }

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Notifications &amp; Alert Routing</h1>
          <p className="muted">
            Multi-channel delivery (Telegram inline ack, WhatsApp, Slack, Email, Webhook), deduplication/throttling, and delivery logs.
          </p>
        </div>
      </div>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {msg ? <div className="token-box">{msg}</div> : null}

      {loading && channels.length === 0 ? <SkeletonRows rows={5} /> : null}

      <div className="grid-2">
        <section className="panel stack-md">
          <h2>Notification Channels ({channels.length})</h2>
          {channels.length === 0 ? (
            <EmptyState
              title="No channels configured"
              description="Add a Telegram, WhatsApp, Slack, Email, or Webhook channel."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Secrets</th>
                    <th>Status</th>
                    {isAdmin ? <th>Action</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {channels.map((ch) => (
                    <tr key={ch.id}>
                      <td>
                        <div className="cell-title">{ch.name}</div>
                        <div className="mono small-meta muted">{ch.id}</div>
                      </td>
                      <td className="mono">{ch.channel_type}</td>
                      <td className="mono">
                        {ch.has_secrets ? 'Encrypted ([REDACTED])' : 'None'}
                      </td>
                      <td>
                        <span className={`status-pill ${ch.enabled ? 'status-online' : ''}`}>
                          {ch.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                      </td>
                      {isAdmin ? (
                        <td>
                          <button
                            type="button"
                            className="btn btn-danger btn-xs"
                            onClick={() => handleDeleteChannel(ch.id)}
                          >
                            Delete
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {isAdmin ? (
            <form onSubmit={handleCreateChannel} className="stack-md token-box">
              <h3>Add Channel</h3>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nch-name">Channel Name</label>
                  <input
                    id="nch-name"
                    required
                    value={chName}
                    onChange={(e) => setChName(e.target.value)}
                    placeholder="SOC On-Call Telegram"
                  />
                </div>
                <div className="field">
                  <label htmlFor="nch-type">Type</label>
                  <select
                    id="nch-type"
                    value={chType}
                    onChange={(e) => setChType(e.target.value as NotificationChannelType)}
                  >
                    <option value="telegram">telegram</option>
                    <option value="whatsapp">whatsapp</option>
                    <option value="slack">slack</option>
                    <option value="email">email</option>
                    <option value="webhook">webhook</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nch-target">
                    {chType === 'telegram'
                      ? 'Chat ID'
                      : chType === 'slack'
                        ? 'Slack Channel'
                        : chType === 'email' || chType === 'whatsapp'
                          ? 'Recipient (to)'
                          : 'Target Label (optional)'}
                  </label>
                  <input
                    id="nch-target"
                    value={chTarget}
                    onChange={(e) => setChTarget(e.target.value)}
                    placeholder={chType === 'telegram' ? '-100123456' : 'soc-alerts'}
                  />
                </div>
                <div className="field">
                  <label htmlFor="nch-url">Webhook / Endpoint URL (optional)</label>
                  <input
                    id="nch-url"
                    value={chUrl}
                    onChange={(e) => setChUrl(e.target.value)}
                    placeholder="https://..."
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nch-sec">Bot Token / Secret (encrypted)</label>
                  <input
                    id="nch-sec"
                    type="password"
                    value={chSecret}
                    onChange={(e) => setChSecret(e.target.value)}
                  />
                </div>
                <div className="field checkbox-field">
                  <label htmlFor="nch-en">
                    <input
                      id="nch-en"
                      type="checkbox"
                      checked={chEnabled}
                      onChange={(e) => setChEnabled(e.target.checked)}
                    />{' '}
                    Enabled
                  </label>
                </div>
              </div>
              <button type="submit" className="btn btn-primary btn-sm">
                Save Channel
              </button>
            </form>
          ) : null}
        </section>

        <section className="panel stack-md">
          <h2>Routing &amp; Throttling Rules ({rules.length})</h2>
          {rules.length === 0 ? (
            <EmptyState
              title="No routing rules configured"
              description="Route alerts/incidents by severity or asset tag with per-window throttling."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Channel</th>
                    <th>Severities</th>
                    <th>Throttle</th>
                    {isAdmin ? <th>Action</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td>{r.name}</td>
                      <td className="mono">{r.channel_id}</td>
                      <td className="mono">{r.severities.join(', ') || 'any'}</td>
                      <td className="mono">
                        {r.throttle_max_count} / {r.throttle_window_seconds}s
                      </td>
                      {isAdmin ? (
                        <td>
                          <button
                            type="button"
                            className="btn btn-danger btn-xs"
                            onClick={() => handleDeleteRule(r.id)}
                          >
                            Delete
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {isAdmin && channels.length > 0 ? (
            <form onSubmit={handleCreateRule} className="stack-md token-box">
              <h3>Add Routing Rule</h3>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nr-name">Rule Name</label>
                  <input
                    id="nr-name"
                    required
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    placeholder="Critical Escalation"
                  />
                </div>
                <div className="field">
                  <label htmlFor="nr-ch">Channel</label>
                  <select
                    id="nr-ch"
                    value={ruleChannelId}
                    onChange={(e) => setRuleChannelId(e.target.value)}
                  >
                    {channels.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.channel_type})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nr-sevs">Severities (comma-separated)</label>
                  <input
                    id="nr-sevs"
                    value={ruleSevs}
                    onChange={(e) => setRuleSevs(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="nr-tags">Asset Tags (optional)</label>
                  <input
                    id="nr-tags"
                    value={ruleTags}
                    onChange={(e) => setRuleTags(e.target.value)}
                    placeholder="personal-data, dc"
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="nr-max">Max in Window</label>
                  <input
                    id="nr-max"
                    type="number"
                    min={1}
                    value={throttleMax}
                    onChange={(e) => setThrottleMax(Math.max(1, Number(e.target.value) || 5))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="nr-win">Window (seconds)</label>
                  <input
                    id="nr-win"
                    type="number"
                    min={1}
                    value={throttleWin}
                    onChange={(e) => setThrottleWin(Math.max(1, Number(e.target.value) || 300))}
                  />
                </div>
              </div>
              <button type="submit" className="btn btn-primary btn-sm">
                Save Routing Rule
              </button>
            </form>
          ) : null}
        </section>
      </div>

      {canMutate ? (
        <section className="panel stack-md">
          <h2>Test Send &amp; Throttling Check</h2>
          <form onSubmit={handleTestSend} className="filter-grid">
            <div className="field">
              <label htmlFor="ts-title">Title</label>
              <input
                id="ts-title"
                required
                value={testTitle}
                onChange={(e) => setTestTitle(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="ts-sev">Severity</label>
              <select
                id="ts-sev"
                value={testSev}
                onChange={(e) => setTestSev(e.target.value as Severity)}
              >
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="ts-story">Story</label>
              <input
                id="ts-story"
                value={testStory}
                onChange={(e) => setTestStory(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="ts-ch">Target Channel (blank = match rules)</label>
              <select
                id="ts-ch"
                value={testChannelId}
                onChange={(e) => setTestChannelId(e.target.value)}
              >
                <option value="">Match Routing Rules</option>
                {channels.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field checkbox-field">
              <button type="submit" className="btn btn-primary btn-sm">
                Send Test Notification
              </button>
            </div>
          </form>
        </section>
      ) : null}

      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <h2>Delivery Logs ({deliveries.length})</h2>
          <select
            aria-label="Filter delivery status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="sent">Sent</option>
            <option value="throttled">Throttled</option>
            <option value="failed">Failed</option>
          </select>
        </div>
        {deliveries.length === 0 ? (
          <EmptyState
            title="No deliveries recorded"
            description="Triggered alert/SLA notifications and test sends appear here with throttle/retry status."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Channel</th>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Attempts</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <Timestamp value={d.created_at} />
                    </td>
                    <td className="mono">
                      {d.channel_type} ({d.channel_id})
                    </td>
                    <td>
                      <span
                        className={`status-pill ${
                          d.status === 'sent'
                            ? 'status-online'
                            : d.status === 'throttled'
                              ? 'status-delayed'
                              : 'status-revoked'
                        }`}
                      >
                        {d.status}
                      </span>
                    </td>
                    <td className="mono">
                      {d.target_type}:{d.target_id}
                    </td>
                    <td className="mono">{d.attempts}</td>
                    <td className="msg-cell">
                      {d.error_message || String(d.payload?.title || d.dedup_key)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
