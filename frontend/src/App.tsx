import { useCallback, useEffect, useState } from 'react';
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from './api/client';
import { AlertDrawer } from './components/AlertDrawer';
import { LoginScreen } from './components/LoginScreen';
import { Sidebar } from './components/Sidebar';
import { SkeletonRows } from './components/StateBlocks';
import { TopBar } from './components/TopBar';
import { AlertsPage } from './pages/AlertsPage';
import { AuditPage } from './pages/AuditPage';
import { DevicesPage } from './pages/DevicesPage';
import { LogExplorerPage } from './pages/LogExplorerPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage, SettingsPage } from './pages/ReportsSettingsPages';
import { RulesPage } from './pages/RulesPage';
import type {
  AuthUser,
  LogFilters,
  NavSection,
  Severity,
  StatsResponse,
  TimeRangeKey,
} from './types';
import { computeTimeRange } from './utils/format';

const EMPTY_LOG_FILTERS: LogFilters = {
  severity: '',
  os: '',
  device_id: '',
  user: '',
  src_ip: '',
  event_code: '',
  q: '',
};

export function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);

  const [section, setSection] = useState<NavSection>('overview');
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('24h');
  const [logFilters, setLogFilters] = useState<LogFilters>(EMPTY_LOG_FILTERS);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);

  const [live, setLive] = useState(true);
  const [refreshTick, setRefreshTick] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [openAlertCount, setOpenAlertCount] = useState<number | null>(null);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setStats(null);
      setSelectedAlertId(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    api
      .me()
      .then((me) => {
        if (!cancelled) {
          setUser({ username: me.username, role: me.role });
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
    setSection('logs');
  }

  async function handleLogout() {
    await api.logout();
    setUser(null);
    setStats(null);
    setSelectedAlertId(null);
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

  return (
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
          onLogout={handleLogout}
        />

        <main className="main-content">
          {section === 'overview' ? (
            <OverviewPage
              stats={stats}
              loading={statsLoading}
              error={statsError}
              timeRange={timeRange}
              onRetry={handleRefresh}
              onSelectSeverity={handleSelectSeverityFromOverview}
              onSelectDevice={handleSelectDeviceLogs}
              onOpenAlert={(id) => setSelectedAlertId(id)}
              onNavigate={setSection}
            />
          ) : null}

          {section === 'alerts' ? (
            <AlertsPage
              refreshTick={refreshTick}
              onOpenAlert={(id) => setSelectedAlertId(id)}
              onCountsChange={() => {}}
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
            />
          ) : null}

          {section === 'devices' ? (
            <DevicesPage
              userRole={user.role}
              refreshTick={refreshTick}
              onInspectDeviceLogs={handleSelectDeviceLogs}
            />
          ) : null}

          {section === 'rules' ? <RulesPage userRole={user.role} refreshTick={refreshTick} /> : null}

          {section === 'reports' ? <ReportsPage timeRange={timeRange} /> : null}

          {section === 'settings' ? <SettingsPage user={user} /> : null}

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
    </div>
  );
}

export default App;
