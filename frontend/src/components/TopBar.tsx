import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { AuthUser, DensityMode, TenantRecord, ThemeMode, TimeRangeKey } from '../types';
import { isMsspRole } from '../utils/format';
import { Timestamp } from './Timestamp';

const THEME_OPTIONS: Array<{ id: ThemeMode; label: string; swatch: string }> = [
  { id: 'obsidian', label: 'Obsidian', swatch: '#C9A24B' },
  { id: 'ivory', label: 'Ivory', swatch: '#8A6A2F' },
  { id: 'graphite', label: 'Graphite', swatch: '#D6D3CB' },
  { id: 'espresso', label: 'Espresso', swatch: '#B8845A' },
];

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
  onSelectTheme,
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
  onSelectTheme: (next: ThemeMode) => void;
  density: DensityMode;
  onToggleDensity: () => void;
  onOpenShortcuts: () => void;
  tenants: TenantRecord[];
  selectedTenantId: string;
  onTenantChange: (tenantId: string) => void;
  onLogout: () => void;
}) {
  const [draftQuery, setDraftQuery] = useState(globalQuery);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuWrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!menuOpen) return;
    function onDocClick(e: MouseEvent) {
      if (menuWrapRef.current && !menuWrapRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setMenuOpen(false);
    }
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen]);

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

          <div ref={menuWrapRef} className="user-menu-wrap">
            <button
              type="button"
              className="btn btn-secondary btn-sm user-menu-trigger"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              aria-label="User menu"
              onClick={() => setMenuOpen((v) => !v)}
            >
              <span className="user-name">{user.username}</span>
              <span className="role-pill">{user.role}</span>
              <span className="muted" aria-hidden="true">▾</span>
            </button>

            {menuOpen ? (
              <div className="user-menu-dropdown" role="menu" aria-label="User preferences and actions">
                <div className="user-menu-section">
                  <div className="section-label-caps">Theme</div>
                  <div className="theme-menu-grid">
                    {THEME_OPTIONS.map((opt) => {
                      const active = theme === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          role="menuitemradio"
                          aria-checked={active}
                          className={`theme-option-btn ${active ? 'theme-option-active' : ''}`}
                          onClick={() => onSelectTheme(opt.id)}
                        >
                          <span className="theme-swatch-dot" style={{ background: opt.swatch }} aria-hidden="true" />
                          <span>{opt.label}</span>
                          {active ? <span className="theme-check" aria-hidden="true">✓</span> : null}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="user-menu-divider" />

                <div className="user-menu-section">
                  <button
                    type="button"
                    role="menuitem"
                    className="menu-action-btn"
                    onClick={() => {
                      onToggleDensity();
                    }}
                  >
                    <span>Density</span>
                    <span className="muted mono small-meta">
                      {density === 'comfortable' ? 'Comfortable' : 'Compact'}
                    </span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="menu-action-btn"
                    onClick={() => {
                      setMenuOpen(false);
                      onOpenShortcuts();
                    }}
                  >
                    <span>Keyboard shortcuts</span>
                    <kbd className="kbd small-meta">?</kbd>
                  </button>
                </div>

                <div className="user-menu-divider" />

                <div className="user-menu-section">
                  <button
                    type="button"
                    role="menuitem"
                    className="menu-action-btn menu-action-danger"
                    onClick={() => {
                      setMenuOpen(false);
                      onLogout();
                    }}
                  >
                    <span>Sign out</span>
                  </button>
                </div>
              </div>
            ) : null}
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
