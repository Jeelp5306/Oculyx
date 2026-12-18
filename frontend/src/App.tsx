import { useCallback, useEffect, useRef, useState } from 'react';
import {
  api,
  ApiError,
  setActiveTenantId,
  setCsrfToken,
  setUnauthorizedHandler,
} from './api/client';
import { AlertDrawer } from './components/AlertDrawer';
import { EntityDrawer } from './components/EntityDrawer';
import { EntityDrawerProvider, type SelectedEntity } from './components/EntityLink';
import { LoginScreen } from './components/LoginScreen';
import { ShortcutHelpModal } from './components/ShortcutHelpModal';
import { Sidebar } from './components/Sidebar';
import { SkeletonRows } from './components/StateBlocks';
import { TopBar } from './components/TopBar';
import { AlertsPage } from './pages/AlertsPage';
import { AuditPage } from './pages/AuditPage';
import { CasesPage } from './pages/CasesPage';
import { CompliancePage } from './pages/CompliancePage';
import { ContextPage } from './pages/ContextPage';
import { DevicesPage } from './pages/DevicesPage';
import { UsersPage } from './pages/UsersPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { LogExplorerPage } from './pages/LogExplorerPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { OverviewPage } from './pages/OverviewPage';
import { PlaybooksPage } from './pages/PlaybooksPage';
import { ReportsPage, SettingsPage } from './pages/ReportsSettingsPages';
import { RulesPage } from './pages/RulesPage';
import { SystemPage } from './pages/SystemPage';
import type {
  AuthUser,
  DensityMode,
  LogFilters,
  NavSection,
  QueryDSL,
  Severity,
  StatsResponse,
  TenantRecord,
  ThemeMode,
  TimeRangeKey,
} from './types';
import { computeTimeRange, isMsspRole } from './utils/format';
import { prefersReducedOrLowPower } from './utils/motion';
import { isTypingTarget } from './utils/useListNavigation';

const EMPTY_LOG_FILTERS: LogFilters = {
  severity: '',
  os: '',
  device_id: '',
  user: '',
  src_ip: '',
  event_code: '',
  q: '',
};

const VALID_THEMES: ReadonlySet<ThemeMode> = new Set([
  'obsidian',
  'ivory',
  'graphite',
  'espresso',
]);

function parseStoredTheme(raw: string | null): ThemeMode | null {
  if (!raw) return null;
  if (raw === 'dark') return 'obsidian';
  if (raw === 'light') return 'ivory';
  return VALID_THEMES.has(raw as ThemeMode) ? (raw as ThemeMode) : null;
}

function detectSystemTheme(): ThemeMode {
  try {
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      return window.matchMedia('(prefers-color-scheme: light)').matches ? 'ivory' : 'obsidian';
    }
  } catch {
    // ignore matchMedia errors
  }
  return 'obsidian';
}

function readStoredTheme(username?: string): ThemeMode {
  try {
    if (username) {
      const userTheme = parseStoredTheme(window.localStorage.getItem(`oculyx.theme.${username}`));
      if (userTheme) return userTheme;
    }
    const globalTheme =
      parseStoredTheme(window.localStorage.getItem('oculyx.theme')) ??
      parseStoredTheme(window.localStorage.getItem('siem.theme'));
    if (globalTheme) return globalTheme;
  } catch {
    // ignore unavailable storage
  }
  return detectSystemTheme();
}

function readStoredDensity(): DensityMode {
  try {
    return window.localStorage.getItem('siem.density') === 'compact' ? 'compact' : 'comfortable';
  } catch {
    return 'comfortable';
  }
}

export function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);

  const [section, setSection] = useState<NavSection>('overview');
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('24h');
  const [logFilters, setLogFilters] = useState<LogFilters>(EMPTY_LOG_FILTERS);
  const [pendingDsl, setPendingDsl] = useState<QueryDSL | null>(null);
  const [incidentQuery, setIncidentQuery] = useState('');
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [selectedEntity, setSelectedEntity] = useState<SelectedEntity | null>(null);
  const [shortcutHelpOpen, setShortcutHelpOpen] = useState(false);

  const [theme, setTheme] = useState<ThemeMode>(() => readStoredTheme());
  const [density, setDensity] = useState<DensityMode>(readStoredDensity);

  const [tenants, setTenants] = useState<TenantRecord[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState('');

  const [live, setLive] = useState(true);
  const [refreshTick, setRefreshTick] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [openAlertCount, setOpenAlertCount] = useState<number | null>(null);

  const pendingGotoRef = useRef<number>(0);

  useEffect(() => {
    if (user?.username) {
      setTheme(readStoredTheme(user.username));
    }
  }, [user?.username]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      if (user?.username) {
        window.localStorage.setItem(`oculyx.theme.${user.username}`, theme);
      }
      window.localStorage.setItem('oculyx.theme', theme);
    } catch {
      // ignore storage quota or availability errors
    }
  }, [theme, user?.username]);

  useEffect(() => {
    document.documentElement.dataset.live = live ? 'true' : 'false';
  }, [live]);

  useEffect(() => {
    document.documentElement.dataset.motion = prefersReducedOrLowPower() ? 'reduced' : 'full';
  }, []);

  useEffect(() => {
    document.documentElement.dataset.density = density;
    try {
      window.localStorage.setItem('siem.density', density);
    } catch {
      // ignore storage quota errors
    }
  }, [density]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setStats(null);
      setSelectedAlertId(null);
      setSelectedEntity(null);
      setActiveTenantId(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    api
      .me()
      .then((me) => {
        if (!cancelled) {
          setUser({ username: me.username, role: me.role, tenant_id: me.tenant_id });
        }
      })
      .catch(() => {
        if (!cancelled) {
          setCsrfToken(null);
          setUser(null);
        }
      })
      .finally(() => {
        if (!cancelled) setCheckingAuth(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!user || !isMsspRole(user.role)) {
      setTenants([]);
      setSelectedTenantId('');
      setActiveTenantId(null);
      return;
    }
    let cancelled = false;
    api
      .getTenants()
      .then((res) => {
        if (!cancelled) setTenants(res.items);
      })
      .catch(() => {
        if (!cancelled) setTenants([]);
      });
    return () => {
      cancelled = true;
    };
  }, [user]);

  const loadStats = useCallback(async () => {
    if (!user) return;
    setStatsLoading(true);
    setStatsError(null);
    try {
      const { from, to } = computeTimeRange(timeRange);
      const [statsRes, alertsRes] = await Promise.all([api.getStats(from, to), api.getAlerts()]);
      setStats(statsRes);
      const openCount = alertsRes.items.filter(
        (a) => a.status === 'new' || a.status === 'acknowledged',
      ).length;
      setOpenAlertCount(openCount);
      const ts = new Date().toISOString();
      setLastUpdated(ts);
      setNowMs(Date.now());
    } catch (err) {
      setStatsError(err instanceof ApiError ? err.message : 'Failed to load dashboard stats.');
    } finally {
      setStatsLoading(false);
    }
  }, [user, timeRange]);

  useEffect(() => {
    if (user) {
      loadStats();
    }
  }, [user, loadStats, refreshTick]);

  useEffect(() => {
    if (!user || !live) return;
    const timer = window.setInterval(() => {
      setRefreshTick((t) => t + 1);
    }, 15000);
    return () => window.clearInterval(timer);
  }, [user, live]);

  useEffect(() => {
    if (!user) return;
    const clock = window.setInterval(() => setNowMs(Date.now()), 10000);
    return () => window.clearInterval(clock);
  }, [user]);

  // Global keyboard shortcuts (/, g + key, ?)
  useEffect(() => {
    if (!user) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target)) return;

      const now = Date.now();
      if (pendingGotoRef.current && now - pendingGotoRef.current <= 1000) {
        const key = e.key.toLowerCase();
        const routeMap: Record<string, NavSection> = {
          o: 'overview',
          i: 'incidents',
          a: 'alerts',
          l: 'logs',
          c: 'cases',
          p: 'playbooks',
          r: 'rules',
          m: 'context',
          d: 'devices',
          k: 'compliance',
          n: 'notifications',
          h: 'system',
        };
        pendingGotoRef.current = 0;
        if (routeMap[key]) {
          e.preventDefault();
          setSection(routeMap[key]);
          return;
        }
      }

      if (e.key === '/') {
        e.preventDefault();
        const nlInput = document.getElementById('nl-search-input');
        const globalInput = document.getElementById('global-search-input');
        (nlInput ?? globalInput)?.focus();
        return;
      }

      if (e.key === '?') {
        e.preventDefault();
        setShortcutHelpOpen((v) => !v);
        return;
      }

      if (e.key.toLowerCase() === 'g') {
        pendingGotoRef.current = now;
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [user]);

  function handleRefresh() {
    setRefreshTick((t) => t + 1);
  }

  function handleGlobalSearch(q: string) {
    setLogFilters((prev) => ({ ...prev, q }));
    setSection('logs');
  }

  function handleSelectSeverityFromOverview(severity: Severity) {
    setLogFilters({ ...EMPTY_LOG_FILTERS, severity });
    setSection('logs');
  }

  function handleSelectDeviceLogs(deviceId: string) {
    setLogFilters({ ...EMPTY_LOG_FILTERS, device_id: deviceId });
    setSelectedAlertId(null);
    setSelectedEntity(null);
    setSection('logs');
  }

  function handlePivotLogsFromEntity(entity: SelectedEntity) {
    const next: LogFilters = { ...EMPTY_LOG_FILTERS };
    if (entity.type === 'ip') next.src_ip = entity.value;
    else if (entity.type === 'user') next.user = entity.value;
    else next.q = entity.value;
    setLogFilters(next);
    setSelectedEntity(null);
    setSelectedAlertId(null);
    setSection('logs');
  }

  function handlePivotIncidentsFromEntity(query: string) {
    setIncidentQuery(query);
    setSelectedEntity(null);
    setSelectedAlertId(null);
    setSection('incidents');
  }

  function handleTenantChange(tid: string) {
    setSelectedTenantId(tid);
    setActiveTenantId(tid || null);
    setRefreshTick((t) => t + 1);
  }

  async function handleLogout() {
    await api.logout();
    setUser(null);
    setStats(null);
    setSelectedAlertId(null);
    setSelectedEntity(null);
    setSelectedTenantId('');
    setActiveTenantId(null);
    setSection('overview');
  }

  if (checkingAuth) {
    return (
      <div className="login-page">
        <div className="login-card">
          <SkeletonRows rows={3} />
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <LoginScreen
        onSuccess={(loggedInUser) => {
          setUser(loggedInUser);
          setSection('overview');
          setRefreshTick((t) => t + 1);
        }}
      />
    );
  }

  const isStale =
    !live ||
    (lastUpdated !== null && nowMs - new Date(lastUpdated).getTime() > 60000) ||
    statsError !== null;

  const listShortcutsActive = !selectedAlertId && !selectedEntity && !shortcutHelpOpen;

  return (
    <EntityDrawerProvider value={(ent) => setSelectedEntity(ent)}>
      <div className="app-shell">
        <Sidebar
          active={section}
          role={user.role}
          openAlertCount={openAlertCount}
          onNavigate={setSection}
        />

        <div className="app-main">
          <TopBar
            user={user}
            timeRange={timeRange}
            onTimeRangeChange={setTimeRange}
            globalQuery={logFilters.q}
            onGlobalSearch={handleGlobalSearch}
            live={live}
            onToggleLive={() => setLive((v) => !v)}
            onRefresh={handleRefresh}
            lastUpdated={lastUpdated}
            isStale={isStale}
            theme={theme}
            onSelectTheme={setTheme}
            density={density}
            onToggleDensity={() => setDensity((d) => (d === 'comfortable' ? 'compact' : 'comfortable'))}
            onOpenShortcuts={() => setShortcutHelpOpen(true)}
            tenants={tenants}
            selectedTenantId={selectedTenantId}
            onTenantChange={handleTenantChange}
            onLogout={handleLogout}
          />

          <main className="main-content">
            {section === 'overview' ? (
              <OverviewPage
                userRole={user.role}
                stats={stats}
                loading={statsLoading}
                error={statsError}
                timeRange={timeRange}
                refreshTick={refreshTick}
                onRetry={handleRefresh}
                onSelectSeverity={handleSelectSeverityFromOverview}
                onSelectDevice={handleSelectDeviceLogs}
                onOpenAlert={(id) => setSelectedAlertId(id)}
                onNavigate={setSection}
                onRunSavedDsl={(dsl) => {
                  setPendingDsl(dsl);
                  setSection('logs');
                }}
              />
            ) : null}

            {section === 'incidents' ? (
              <IncidentsPage
                userRole={user.role}
                refreshTick={refreshTick}
                initialQuery={incidentQuery}
                onOpenAlert={(id) => setSelectedAlertId(id)}
                shortcutsEnabled={listShortcutsActive}
              />
            ) : null}

            {section === 'alerts' ? (
              <AlertsPage
                refreshTick={refreshTick}
                onOpenAlert={(id) => setSelectedAlertId(id)}
                onCountsChange={() => {}}
                shortcutsEnabled={listShortcutsActive}
              />
            ) : null}

            {section === 'logs' ? (
              <LogExplorerPage
                filters={logFilters}
                onFiltersChange={setLogFilters}
                timeRange={timeRange}
                onTimeRangeChange={setTimeRange}
                severityCounts={stats ? stats.severity_counts : null}
                refreshTick={refreshTick}
                initialDsl={pendingDsl}
                onConsumedInitialDsl={() => setPendingDsl(null)}
                shortcutsEnabled={listShortcutsActive}
              />
            ) : null}

            {section === 'cases' ? <CasesPage userRole={user.role} refreshTick={refreshTick} /> : null}

            {section === 'playbooks' ? (
              <PlaybooksPage userRole={user.role} refreshTick={refreshTick} />
            ) : null}

            {section === 'devices' ? (
              <DevicesPage
                userRole={user.role}
                refreshTick={refreshTick}
                onInspectDeviceLogs={handleSelectDeviceLogs}
              />
            ) : null}

            {section === 'rules' ? <RulesPage userRole={user.role} refreshTick={refreshTick} /> : null}

            {section === 'context' ? (
              <ContextPage userRole={user.role} refreshTick={refreshTick} />
            ) : null}

            {section === 'compliance' ? (
              <CompliancePage userRole={user.role} refreshTick={refreshTick} />
            ) : null}

            {section === 'notifications' ? (
              <NotificationsPage userRole={user.role} refreshTick={refreshTick} />
            ) : null}

            {section === 'system' ? (
              <SystemPage userRole={user.role} refreshTick={refreshTick} />
            ) : null}

            {section === 'reports' ? <ReportsPage timeRange={timeRange} /> : null}

            {section === 'settings' ? <SettingsPage user={user} /> : null}

            {section === 'users' ? <UsersPage userRole={user.role} refreshTick={refreshTick} /> : null}

            {section === 'audit' ? <AuditPage userRole={user.role} refreshTick={refreshTick} /> : null}
          </main>
        </div>

        <AlertDrawer
          alertId={selectedAlertId}
          userRole={user.role}
          onClose={() => setSelectedAlertId(null)}
          onUpdated={handleRefresh}
          onOpenEventInExplorer={handleSelectDeviceLogs}
        />

        <EntityDrawer
          entity={selectedEntity}
          onClose={() => setSelectedEntity(null)}
          onSelectEntity={(next) => setSelectedEntity(next)}
          onPivotLogs={handlePivotLogsFromEntity}
          onPivotIncidents={handlePivotIncidentsFromEntity}
          onOpenAlert={(id) => {
            setSelectedEntity(null);
            setSelectedAlertId(id);
          }}
        />

        <ShortcutHelpModal
          open={shortcutHelpOpen}
          onClose={() => setShortcutHelpOpen(false)}
        />
      </div>
    </EntityDrawerProvider>
  );
}

export default App;
