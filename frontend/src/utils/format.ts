import type { NormalizedEvent, Severity, TimeRangeKey } from '../types';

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
