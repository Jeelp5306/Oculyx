import { useState, type FormEvent } from 'react';
import type { AuthUser, TimeRangeKey } from '../types';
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
          <div className="segmented" role="group" aria-label="Time range">
            {(['1h', '24h', '7d'] as TimeRangeKey[]).map((key) => (
              <button
                key={key}
                type="button"
                className={`seg-btn ${timeRange === key ? 'seg-btn-active' : ''}`}
                aria-pressed={timeRange === key}
                onClick={() => onTimeRangeChange(key)}
              >
                {key}
              </button>
            ))}
          </div>

          <form onSubmit={handleSearchSubmit} className="global-search" role="search">
            <label htmlFor="global-search-input" className="sr-only">
              Search logs (plain text)
            </label>
            <input
              id="global-search-input"
              type="search"
              value={draftQuery}
              onChange={(e) => setDraftQuery(e.target.value)}
              placeholder="Search logs (plain text: user, IP, command, message)..."
            />
            <button type="submit" className="btn btn-secondary btn-sm">
              Search
            </button>
          </form>
        </div>

        <div className="topbar-right">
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
