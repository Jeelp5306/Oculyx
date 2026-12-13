export type UserRole = 'admin' | 'analyst' | 'auditor';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type DeviceOS = 'windows' | 'linux' | 'macos' | 'android';

export type DeviceType = 'server' | 'laptop' | 'phone';

export type DeviceStatus = 'Online' | 'Delayed' | 'Offline' | 'Revoked';

export type AlertStatus = 'new' | 'acknowledged' | 'closed' | 'false_positive';

export type RuleStatus = 'draft' | 'testing' | 'active' | 'disabled';

export type TimeRangeKey = '1h' | '24h' | '7d';

export type NavSection =
  | 'overview'
  | 'alerts'
  | 'logs'
  | 'devices'
  | 'rules'
  | 'reports'
  | 'settings'
  | 'audit';

export interface AuthUser {
  username: string;
  role: UserRole;
}

export interface NormalizedEvent {
  event_id: string;
  schema_version: string;
  event_time: string;
  ingest_time: string;
  device: {
    id: string;
    hostname: string;
    os: DeviceOS;
  };
  source: string;
  event_code: string | null;
  category: string;
  action: string;
  user: string | null;
  target_user: string | null;
  group: { name: string | null; sid: string | null } | null;
  src_ip: string | null;
  process: { command_line: string | null } | null;
  object_name: string | null;
  severity: Severity;
  rule_ids: string[];
  flags: string[];
  message: string;
  raw: string;
}

export interface AlertHistoryEntry {
  timestamp: string;
  actor: string;
  status: AlertStatus;
  assignee: string | null;
  reason: string | null;
}

export interface AlertRecord {
  alert_id: string;
  rule_id: string;
  rule_title: string;
  attack_ids: string[];
  severity: Severity;
  device_id: string;
  device_hostname: string;
  device_os: DeviceOS;
  user: string | null;
  target_user: string | null;
  group_key: string;
  count: number;
  first_seen: string;
  last_seen: string;
  status: AlertStatus;
  assignee: string | null;
  reason: string | null;
  version: number;
  event_ids: string[];
  notify: boolean;
  history: AlertHistoryEntry[];
}

export interface RuleRecord {
  id: string;
  title: string;
  version: number;
  status: RuleStatus;
  severity: Severity;
  attack: string[];
  data_source: string[];
  condition: string;
  group_by: string[];
  window_seconds: number | null;
  threshold: number;
  false_positives: string[];
  test: string;
  playbook: string;
  builtin: boolean;
}

export interface AlertDetail extends AlertRecord {
  rule: RuleRecord | null;
  related_events: NormalizedEvent[];
}

export interface DeviceRecord {
  id: string;
  hostname: string;
  os: DeviceOS;
  device_type: DeviceType;
  is_crown_jewel: boolean;
  agent_version: string | null;
  last_seen: string | null;
  cert_serial: string | null;
  cert_expires_at: string | null;
  revoked: boolean;
  revoked_at: string | null;
  created_at: string;
  status: DeviceStatus;
  silent: boolean;
  events_per_minute: number;
}

export interface EnrolmentTokenResponse {
  token: string;
  expires_at: string;
  device_type: DeviceType;
  is_crown_jewel: boolean;
}

export interface TimeBucket {
  bucket: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface TopDeviceRisk {
  device_id: string;
  hostname: string;
  os: string;
  open_alerts: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total_events: number;
}

export interface StatsResponse {
  from: string;
  to: string;
  severity_counts: Record<Severity, number>;
  events_over_time: TimeBucket[];
  top_devices: TopDeviceRisk[];
  device_health: {
    by_status: Record<DeviceStatus, number>;
    by_os: Record<
      string,
      {
        total: number;
        Online: number;
        Delayed: number;
        Offline: number;
        Revoked: number;
      }
    >;
  };
  latest_alerts: AlertRecord[];
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string | null;
  details: Record<string, unknown>;
}

export interface LogFilters {
  severity: Severity | '';
  os: DeviceOS | '';
  device_id: string;
  user: string;
  src_ip: string;
  event_code: string;
  q: string;
}

export interface RuleTestResponse {
  matched_count: number;
  matched_event_ids: string[];
  alerts: AlertRecord[];
}
