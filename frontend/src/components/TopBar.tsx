import { useState, type FormEvent } from 'react';
import type { AuthUser, DensityMode, TenantRecord, ThemeMode, TimeRangeKey } from '../types';
import { isMsspRole } from '../utils/format';
import { Timestamp } from './Timestamp';

export function TopBar({
  user,
  timeRange,
  onTimeRangeChange,
  globalQuery,
  onGlobalSearch,
  live,
  onToggleLive,
  onRefresh,
  lastUpdated,
  isStale,
  theme,
  onToggleTheme,
  density,
  onToggleDensity,
  onOpenShortcuts,
  tenants,
  selectedTenantId,
  onTenantChange,
  onLogout,
}: {
  user: AuthUser;
  timeRange: TimeRangeKey;
  onTimeRangeChange: (range: TimeRangeKey) => void;
  globalQuery: string;
  onGlobalSearch: (q: string) => void;
  live: boolean;
  onToggleLive: () => void;
  onRefresh: () => void;
  lastUpdated: string | null;
  isStale: boolean;
  theme: ThemeMode;
  onToggleTheme: () => void;
  density: DensityMode;
  onToggleDensity: () => void;
  onOpenShortcuts: () => void;
  tenants: TenantRecord[];
  selectedTenantId: string;
  onTenantChange: (tenantId: string) => void;
  onLogout: () => void;
}) {
  const [draftQuery, setDraftQuery] = useState(globalQuery);

  function handleSearchSubmit(e: FormEvent) {
    e.preventDefault();
    onGlobalSearch(draftQuery);
  }

  return (
    <header className="topbar-wrap">
      <div className="topbar">
        <div className="topbar-left">
          <form onSubmit={handleSearchSubmit} className="global-search" role="search">
            <label htmlFor="global-search-input" className="sr-only">
              Search logs (plain text)
            </label>
            <div className="top-search-box">
              <input
                id="global-search-input"
                type="search"
                value={draftQuery}
                onChange={(e) => setDraftQuery(e.target.value)}
                placeholder="Search hosts, IPs, rule IDs, or raw logs..."
              />
              <kbd className="search-kbd-hint" aria-hidden="true">/</kbd>
            </div>
            <button type="submit" className="btn btn-secondary btn-sm">
              Search
            </button>
          </form>

          {isMsspRole(user.role) && tenants.length > 0 ? (
            <div className="field-inline">
              <label htmlFor="tenant-scope-select" className="muted small-meta">
                Tenant
              </label>
              <select
                id="tenant-scope-select"
                value={selectedTenantId}
                onChange={(e) => onTenantChange(e.target.value)}
                aria-label="Tenant scope"
              >
                <option value="">All Tenants</option>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.id})
                  </option>
                ))}
              </select>
            </div>
          ) : null}
        </div>

        <div className="topbar-right">
          <div className="time-tabs" role="group" aria-label="Time range">
            {(['1h', '24h', '7d'] as TimeRangeKey[]).map((key) => (
              <button
                key={key}
                type="button"
                className={`time-tab-btn ${timeRange === key ? 'time-tab-active' : ''}`}
                aria-pressed={timeRange === key}
                onClick={() => onTimeRangeChange(key)}
              >
                {key}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onToggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            title="Toggle Dark / Light theme"
          >
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onToggleDensity}
            aria-label={`Switch to ${density === 'comfortable' ? 'compact' : 'comfortable'} density`}
            title="Toggle Comfortable / Compact density"
          >
            {density === 'comfortable' ? 'Compact' : 'Comfortable'}
          </button>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onOpenShortcuts}
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts (?)"
          >
            ?
          </button>

          <button
            type="button"
            className={`btn btn-sm ${live ? 'btn-live' : 'btn-secondary'}`}
            aria-pressed={live}
            onClick={onToggleLive}
            title={live ? 'Auto-refresh every 15s (click to pause)' : 'Auto-refresh paused (click to resume)'}
          >
            <span className={`live-dot ${live ? 'live-dot-on' : ''}`} aria-hidden="true" />
            <span>{live ? 'Live' : 'Paused'}</span>
          </button>

          <button type="button" className="btn btn-secondary btn-sm" onClick={onRefresh}>
            Refresh
          </button>

          <div className="user-chip" aria-label="Current user">
            <span className="user-name">{user.username}</span>
            <span className="role-pill">{user.role}</span>
            <button type="button" className="btn btn-ghost btn-sm" onClick={onLogout}>
              Logout
            </button>
          </div>
        </div>
      </div>

      {isStale ? (
        <div className="stale-banner" role="status">
          <span>
            Stale data — {!live ? 'auto-refresh is paused.' : 'latest refresh is older than 60s.'}{' '}
            Last update: <Timestamp value={lastUpdated} />
          </span>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onRefresh}>
            Update now
          </button>
        </div>
      ) : null}
    </header>
  );
}
