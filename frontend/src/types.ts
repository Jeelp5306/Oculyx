export type UserRole =
  | 'admin'
  | 'analyst'
  | 'auditor'
  | 'mssp_admin'
  | 'mssp_analyst'
  | 'tenant_admin'
  | 'tenant_viewer';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type DeviceOS = 'windows' | 'linux' | 'macos' | 'android';

export type DeviceType = 'server' | 'laptop' | 'phone';

export type DeviceStatus = 'Online' | 'Delayed' | 'Offline' | 'Revoked';

export type AlertStatus = 'new' | 'acknowledged' | 'closed' | 'false_positive';

export type RuleStatus = 'draft' | 'testing' | 'active' | 'disabled';

export type TimeRangeKey = '1h' | '24h' | '7d';

export type ThemeMode = 'dark' | 'light';

export type DensityMode = 'comfortable' | 'compact';

export type HomePersona = 'analyst' | 'manager' | 'ciso';

export type NavSection =
  | 'overview'
  | 'incidents'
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
  tenant_id?: string;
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

/* --- F1.1 Incidents --- */
export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'closed';

export interface EntityRef {
  type: string;
  value: string;
}

export interface IncidentRecord {
  id: string;
  tenant_id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  first_seen: string;
  last_seen: string;
  story_text: string;
  created_at: string;
  updated_at: string;
  alert_ids: string[];
  alert_count: number;
  entities: EntityRef[];
}

export interface IncidentTimelineStep {
  step: number;
  timestamp: string;
  last_seen: string;
  tactic: string;
  attack_ids: string[];
  rule_id: string;
  alert_id: string;
  severity: Severity;
  title: string;
  summary: string;
  count: number;
  device_hostname: string;
  user: string | null;
  event_ids: string[];
}

export interface IncidentDetail extends IncidentRecord {
  alerts: AlertRecord[];
  timeline: IncidentTimelineStep[];
  related_events: NormalizedEvent[];
}

export interface IncidentSplitResponse {
  source_incident: IncidentRecord;
  new_incident: IncidentRecord;
}

/* --- F1.2 Entity Investigation --- */
export type EntityType = 'ip' | 'user' | 'host' | 'domain' | 'hash';

export interface EntityTimelineItem {
  kind: 'event' | 'alert';
  timestamp: string;
  id: string;
  severity: Severity;
  title: string;
  summary: string;
  device_id: string;
  device_hostname: string;
  user: string | null;
  src_ip?: string | null;
  source?: string;
  rule_id?: string;
  attack_ids?: string[];
}

export interface EntityPeerCount {
  value: string;
  count: number;
}

export interface EntityGeoInfo {
  ip?: string;
  country?: string;
  country_name?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string;
  org?: string;
  is_internal?: boolean;
}

export interface EntityProfile {
  entity: { type: EntityType; value: string };
  summary: {
    first_seen: string | null;
    last_seen: string | null;
    event_count: number;
    alert_count: number;
    incident_count: number;
    open_alerts: number;
  };
  timeline: EntityTimelineItem[];
  related_alerts: AlertRecord[];
  related_incidents: IncidentRecord[];
  geo: EntityGeoInfo | null;
  intel_verdict: {
    verdict: 'malicious' | 'unknown';
    max_confidence: number;
    matches: Array<{
      id?: string;
      type?: string;
      value?: string;
      source?: string;
      confidence: number;
      tags?: string[];
      expires_at?: string | null;
    }>;
  };
  asset_info: Record<string, unknown> | Array<Record<string, unknown>> | null;
  devices: Array<Record<string, unknown>>;
  top_peers: {
    ips: EntityPeerCount[];
    users: EntityPeerCount[];
    hosts: EntityPeerCount[];
  };
}

export interface EntityTimelineResponse {
  entity: { type: EntityType; value: string };
  total: number;
  items: EntityTimelineItem[];
}

/* --- F1.3 Explain --- */
export interface RedactedEventPreview {
  event_id: string;
  timestamp: string;
  source: string;
  category: string;
  action: string;
  user: string | null;
  src_ip: string | null;
  message: string;
  command_line: string | null;
  raw: string;
}

export interface ExplanationResponse {
  why_fired: string;
  severity_reasoning: string;
  benign_causes: string[];
  next_steps: string[];
  source: 'ai' | 'template';
  cached?: boolean;
  redacted_preview: RedactedEventPreview[];
}

/* --- F1.4 / F6.2 Search & Saved Searches --- */
export type DSLField =
  | 'severity'
  | 'os'
  | 'device_id'
  | 'hostname'
  | 'user'
  | 'target_user'
  | 'src_ip'
  | 'event_code'
  | 'source'
  | 'category'
  | 'action'
  | 'q'
  | 'country'
  | 'external_ip';

export type DSLOp = 'eq' | 'neq' | 'in' | 'contains';

export type DSLScalar = string | number | boolean;

export interface QueryFilter {
  field: DSLField;
  op: DSLOp;
  value: DSLScalar | DSLScalar[];
}

export type DSLTimeRange = '15m' | '1h' | '6h' | '24h' | '7d' | '30d' | 'custom';

export interface QueryDSL {
  filters: QueryFilter[];
  time_range: DSLTimeRange;
  from_time?: string | null;
  to_time?: string | null;
  limit: number;
  sort: 'desc' | 'asc';
}

export interface NLSearchResponse {
  dsl: QueryDSL;
  dsl_text: string;
  results: NormalizedEvent[];
  total: number;
  source: string;
}

export interface DSLSearchResponse {
  dsl: QueryDSL;
  dsl_text: string;
  results: NormalizedEvent[];
  total: number;
}

export interface SavedSearchRecord {
  id: string;
  tenant_id: string;
  owner_username: string;
  name: string;
  dsl: QueryDSL;
  dsl_text: string;
  shared: boolean;
  pin_as_widget: boolean;
  created_at: string;
}

/* --- F6.1 / F6.2 Layouts & Role Homes --- */
export type DashboardWidgetId =
  | 'severity_cards'
  | 'events_chart'
  | 'incidents_queue'
  | 'latest_alerts'
  | 'top_devices'
  | 'device_health'
  | 'manager_kpis'
  | 'analyst_workload'
  | 'noisy_rules'
  | 'ciso_posture'
  | 'compliance_summary'
  | 'pinned_searches';

export interface DashboardLayoutWidget {
  id: DashboardWidgetId;
  visible: boolean;
}

export interface DashboardLayoutData {
  persona?: HomePersona;
  widgets: DashboardLayoutWidget[];
}

export interface DashboardLayoutRecord {
  id: string;
  tenant_id: string;
  owner_username: string;
  name: string;
  layout: DashboardLayoutData | Array<Record<string, unknown>>;
  shared: boolean;
  updated_at: string;
}

/* --- Multi-tenant & Persona Summary Types --- */
export interface TenantRecord {
  id: string;
  name: string;
  grouping_window_minutes: number;
  retention_days: number;
  branding: Record<string, unknown>;
  created_at: string;
  events_today: number;
  events_24h: number;
  total_events: number;
  open_alerts: number;
  devices_count: number;
}

export interface CaseSummaryRecord {
  id: string;
  title: string;
  severity: Severity;
  status: string;
  assignee: string | null;
  created_at: string;
  updated_at: string;
  sla_due_at: string;
  sla_breached: boolean;
  sla_remaining_seconds: number;
}

export interface DPDPSummary {
  tenant_id: string;
  readiness_score: number;
  readiness_status: string;
  gap_count: number;
  inventory_summary: {
    personal_data_assets: number;
    unowned_assets: number;
    assets_with_open_alerts: number;
  };
  breach_summary: {
    total: number;
    open: number;
    certin_overdue: number;
    dpb_overdue: number;
  };
  consent_summary: {
    total: number;
    open: number;
    overdue: number;
  };
}

export interface CertinSummary {
  tenant_id: string;
  reporting_tracker: Array<{
    target_type: string;
    id: string;
    title: string;
    severity: string;
    overdue: boolean;
    seconds_remaining: number;
  }>;
  checklist: {
    completeness_percent: number;
    required_completeness_percent: number;
    missing_required_sources: string[];
  };
  retention: {
    retention_days: number;
    compliant_180d: boolean;
  };
  ntp: {
    status: string;
    skew_events?: number;
  };
  audit_proof: {
    valid: boolean;
    checked_entries: number;
  };
}
