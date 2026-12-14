import type { HomePersona, NormalizedEvent, Severity, TimeRangeKey, UserRole } from '../types';

export function computeTimeRange(range: TimeRangeKey, now: Date = new Date()): { from: string; to: string } {
  const hours = range === '1h' ? 1 : range === '24h' ? 24 : 24 * 7;
  const fromDate = new Date(now.getTime() - hours * 3600 * 1000);
  return {
    from: fromDate.toISOString(),
    to: now.toISOString(),
  };
}

export function toUtcIso(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toISOString();
}

export function formatLocalTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatShortBucket(iso: string, range: TimeRangeKey): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  if (range === '7d') {
    return dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }
  return dt.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

export function formatNumber(n: number): string {
  return n.toLocaleString();
}

export function formatDurationMinutes(minutes: number): string {
  if (!Number.isFinite(minutes) || minutes <= 0) return '0m';
  if (minutes < 60) return `${Math.round(minutes)}m`;
  const hours = Math.floor(minutes / 60);
  const rem = Math.round(minutes % 60);
  return rem > 0 ? `${hours}h ${rem}m` : `${hours}h`;
}

export function explainSeverity(event: NormalizedEvent): string {
  const parts: string[] = [];
  if (event.rule_ids.length > 0) {
    parts.push(`Matched rule(s): ${event.rule_ids.join(', ')}`);
  }
  if (event.flags.includes('clock_skew')) {
    parts.push('Clock skew >5m');
  }
  if (event.flags.includes('late')) {
    parts.push('Late arrival (>24h)');
  }
  if (event.flags.includes('host_mismatch')) {
    parts.push('Hostname mismatch vs verified cert');
  }
  if (event.flags.includes('truncated')) {
    parts.push('Payload truncated to safety limit');
  }
  if (parts.length > 0) {
    return parts.join(' · ');
  }
  if (event.device.os === 'linux') {
    return `Baseline syslog/auditd severity (${event.severity.toUpperCase()})`;
  }
  return `Baseline ${event.device.os} event severity (${event.severity.toUpperCase()})`;
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
};

export function isMsspRole(role: UserRole): boolean {
  return role === 'mssp_admin' || role === 'mssp_analyst';
}

export function canMutateAnalyst(role: UserRole): boolean {
  return (
    role === 'admin' ||
    role === 'analyst' ||
    role === 'mssp_admin' ||
    role === 'mssp_analyst' ||
    role === 'tenant_admin'
  );
}

export function canMutateAdmin(role: UserRole): boolean {
  return role === 'admin' || role === 'mssp_admin' || role === 'tenant_admin';
}

export function canViewAudit(role: UserRole): boolean {
  return (
    role === 'admin' ||
    role === 'auditor' ||
    role === 'mssp_admin' ||
    role === 'mssp_analyst' ||
    role === 'tenant_admin'
  );
}

export function defaultPersonaForRole(role: UserRole): HomePersona {
  if (role === 'auditor') return 'ciso';
  if (role === 'admin' || role === 'mssp_admin' || role === 'tenant_admin') return 'manager';
  return 'analyst';
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatCountdownSeconds(seconds: number): string {
  const abs = Math.abs(Math.round(seconds));
  const hrs = Math.floor(abs / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const label = hrs > 0 ? `${hrs}h ${mins}m` : `${mins}m`;
  return seconds < 0 ? `Overdue by ${label}` : `${label} left`;
}
