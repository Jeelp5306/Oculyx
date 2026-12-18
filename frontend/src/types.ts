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

export type ThemeMode = 'obsidian' | 'ivory' | 'graphite' | 'espresso';

export type DensityMode = 'comfortable' | 'compact';

export type HomePersona = 'analyst' | 'manager' | 'ciso';

export type NavSection =
  | 'overview'
  | 'incidents'
  | 'alerts'
  | 'logs'
  | 'cases'
  | 'playbooks'
  | 'devices'
  | 'rules'
  | 'context'
  | 'compliance'
  | 'notifications'
  | 'system'
  | 'reports'
  | 'settings'
  | 'users'
  | 'audit';

export interface UserRecord {
  username: string;
  tenant_id: string;
  role: UserRole;
  failed_attempts: number;
  locked_until: string | null;
}

export interface UserMutationResponse {
  user: UserRecord;
  totp_secret?: string;
  totp_uri?: string;
}

export interface DevicePurgeSummary {
  device_id?: string;
  hostname?: string;
  devices?: number;
  events: number;
  dead_letters?: number;
  alerts: number;
  incidents: number;
  baselines?: number;
}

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

export interface RuleExclusion {
  field: string;
  value: string;
  op: 'equals' | 'contains' | 'startswith' | 'endswith';
}

export interface RuleRecord {
  id: string;
  tenant_id?: string;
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
  exclusions?: RuleExclusion[];
  logsource?: Record<string, string>;
  tags?: string[];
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
  previous_severity_counts?: Record<Severity, number>;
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
  generated_at?: string;
  incident_categories?: Array<{ id: string; label: string; description: string }>;
  reporting_tracker: Array<{
    target_type: string;
    id: string;
    tenant_id?: string;
    title: string;
    severity: string;
    status?: string;
    certin_category?: string;
    detected_at?: string;
    deadline_utc?: string;
    overdue: boolean;
    seconds_remaining: number;
  }>;
  checklist: {
    tenant_id?: string;
    checked_at?: string;
    items?: CertinChecklistItem[];
    completeness_percent: number;
    required_completeness_percent: number;
    missing_required_sources: string[];
    missing_optional_sources?: string[];
  };
  retention: RetentionStatus;
  ntp: NTPClockSkewSummary;
  audit_proof: AuditChainProof;
}

/* --- F2.1 / F2.2 / F2.3 / F2.4 Detection, Sigma, MITRE, Replay & Baselines --- */
export interface SigmaUnsupportedItem {
  title: string;
  id: string | null;
  source: string;
  reason: string;
}

export interface SigmaImportResponse {
  imported_count: number;
  unsupported_count: number;
  imported: RuleRecord[];
  unsupported: SigmaUnsupportedItem[];
  rules_version: number;
}

export interface SigmaBulkEnableResponse {
  updated_count: number;
  rule_ids: string[];
  status: RuleStatus;
}

export interface MitreRuleRef {
  id: string;
  title: string;
  status: string;
  severity: Severity;
  data_source: string[];
}

export interface MitreTechniqueCell {
  technique_id: string;
  name: string;
  tactic: string;
  enabled_rule_count: number;
  covered: boolean;
  recent_hits: number;
  data_sources: string[];
  rules: MitreRuleRef[];
}

export interface MitreTacticColumn {
  id: string;
  name: string;
  techniques: MitreTechniqueCell[];
}

export interface MitreCoverageResponse {
  tactics: MitreTacticColumn[];
  cells: Record<string, MitreTechniqueCell>;
  available_sources: string[];
  applied_sources: string[];
  summary: {
    total_techniques: number;
    covered_techniques: number;
    blind_spots: number;
    coverage_pct: number;
  };
  generated_at: string;
}

export interface RuleReplaySampleEvent {
  event_id: string;
  event_time: string;
  device_id: string;
  device_hostname: string;
  user: string | null;
  target_user: string | null;
  src_ip: string | null;
  source: string;
  event_code: string | null;
  action: string;
  command_line: string | null;
  object_name: string | null;
  message: string;
}

export interface RuleReplaySummary {
  rule_id: string;
  rule_title: string;
  days: number;
  from: string;
  to: string;
  events_scanned: number;
  hit_count: number;
  alert_count: number;
  estimated_alerts_per_day: number;
  hits_per_day: Array<{ date: string; count: number }>;
  top_entities: Array<{ entity_type: string; entity: string; count: number }>;
  sample_events: RuleReplaySampleEvent[];
}

export type BaselineMetric =
  | 'login_hours'
  | 'source_countries'
  | 'hosts_accessed'
  | 'event_volume'
  | 'rare_processes';

export interface BaselineRecord {
  id?: string;
  tenant_id: string;
  entity_type: string;
  entity_id: string;
  metric: BaselineMetric | string;
  window: string;
  stats: Record<string, unknown>;
  sample_days: number;
  learning_days: number;
  maturity_days: number;
  is_mature: boolean;
  maturity_pct: number;
  updated_at: string;
}

export interface BaselineAnomalyItem {
  alert_id: string;
  rule_id: string;
  metric: string;
  entity_type: string;
  entity_id: string;
  why: string;
  reason: string;
  usual: unknown;
  observed: unknown;
}

export interface BaselineEvaluateResponse {
  evaluated_events: number;
  updated_baselines: number;
  anomaly_count: number;
  anomalies: BaselineAnomalyItem[];
  alerts: AlertRecord[];
  baselines: BaselineRecord[];
  evaluated_at: string;
}

/* --- F3.1 Playbooks --- */
export type PlaybookAction =
  | 'block_ip'
  | 'disable_user'
  | 'isolate_host'
  | 'notify'
  | 'create_ticket'
  | 'run_enrichment';

export interface PlaybookStep {
  action: PlaybookAction;
  target_type?: string;
  target?: string | null;
  params?: Record<string, unknown>;
}

export interface PlaybookRecord {
  id: string;
  tenant_id: string;
  name: string;
  trigger: {
    rule_ids?: string[];
    severities?: string[];
    entity_types?: string[];
  };
  steps: PlaybookStep[];
  enabled: boolean;
  auto_approve: boolean;
  created_at: string;
  updated_at: string;
}

export interface PlaybookRunRecord {
  id: string;
  tenant_id: string;
  playbook_id: string;
  alert_id: string | null;
  incident_id: string | null;
  target_type: string;
  target: string;
  status: string;
  dry_run: boolean;
  approver: string | null;
  approved_at: string | null;
  rollback: {
    steps?: Array<Record<string, unknown>>;
    planned_steps?: Array<Record<string, unknown>>;
  };
  rolled_back_by: string | null;
  rolled_back_at: string | null;
  log: Array<Record<string, unknown>>;
  created_at: string;
  updated_at: string;
}

export interface PlaybookAllowlistEntry {
  id: string;
  tenant_id: string;
  entity_type: 'ip' | 'cidr' | 'host' | 'device' | 'user' | 'account' | string;
  value: string;
  reason: string;
  created_by: string;
  created_at: string;
}

/* --- F3.2 / F3.3 Cases & Reports --- */
export type CaseStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed';
export type CaseResolutionType = 'true_positive' | 'benign_positive' | 'false_positive' | 'duplicate';

export interface SuggestedExclusion {
  rule_id: string;
  field: string;
  op: 'equals' | 'contains' | 'startswith' | 'endswith';
  value: string;
  reason: string;
  apply_endpoint: string;
  candidates?: Array<{ rule_id: string; field: string; op: string; value: string }>;
}

export interface CaseNoteRecord {
  id: string;
  tenant_id: string;
  case_id: string;
  author: string;
  body: string;
  note_type: string;
  attachments: Array<Record<string, unknown>>;
  created_at: string;
}

export interface CaseRecord extends CaseSummaryRecord {
  tenant_id: string;
  description: string;
  status: CaseStatus;
  tags: string[];
  incident_id: string | null;
  alert_ids: string[];
  resolution_type: CaseResolutionType | null;
  resolution_notes: string | null;
  sla_target_minutes: number;
  sla_breached_at: string | null;
  resolved_at: string | null;
  closed_at: string | null;
  suggested_exclusion: SuggestedExclusion | null;
  created_by: string;
}

export interface CaseDetail extends CaseRecord {
  notes: CaseNoteRecord[];
}

export interface CaseReportJSON {
  case_id: string;
  title: string;
  template: 'technical' | 'management' | 'compliance';
  generated_at: string;
  evidence_sha256: string;
  tenant: { id: string; name: string; branding: Record<string, unknown> };
  summary: Record<string, unknown>;
  sla: Record<string, unknown>;
  affected_entities: {
    hosts: string[];
    users: string[];
    mitre_techniques: string[];
    holds_personal_data: boolean;
  };
  timeline: Array<{ timestamp: string; kind: string; summary: string }>;
  actions_taken: PlaybookRunRecord[];
  notes: CaseNoteRecord[];
  recommendations: string[];
  executive_brief?: string;
  compliance?: Record<string, unknown>;
}

/* --- F5.x Assets, Threat Intel & Threat Map --- */
export interface AssetRecord {
  id: string;
  tenant_id: string;
  hostname: string;
  ips: string[];
  owner: string | null;
  os: string;
  asset_type: string;
  environment: string;
  criticality: number;
  tags: string[];
  holds_personal_data: boolean;
  dpdp_metadata: Record<string, unknown>;
  is_known: boolean;
  first_seen: string;
  last_seen: string;
}

export interface AssetDetail extends AssetRecord {
  alerts: AlertRecord[];
  log_sources: string[];
}

export interface IOCRecord {
  id: string;
  tenant_id: string;
  indicator_type: 'ip' | 'domain' | 'hash' | string;
  indicator: string;
  source: string;
  confidence: number;
  tags: string[];
  ttl_seconds: number;
  expires_at: string | null;
  first_seen: string;
  last_seen: string;
}

export interface IntelConnectorRecord {
  id?: string;
  tenant_id: string;
  provider: 'abuseipdb' | 'otx' | 'virustotal' | 'misp' | string;
  enabled: boolean;
  has_api_key: boolean;
  api_key: string | null;
  base_url: string | null;
  rate_limit_per_min: number;
  ttl_seconds: number;
  config: Record<string, unknown>;
  updated_at?: string;
}

export interface ThreatMapLocation {
  country: string;
  country_name: string;
  city: string;
  lat: number;
  lon: number;
  is_internal: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unique_ips: number;
}

export interface ThreatMapFeedItem {
  event_id: string;
  event_time: string;
  src_ip: string;
  country: string;
  city: string;
  severity: Severity | string;
  category: string;
  message: string;
}

export interface ThreatMapResponse {
  demo: boolean;
  window: string;
  generated_at: string;
  locations: ThreatMapLocation[];
  live_feed: ThreatMapFeedItem[];
  summary: {
    total_events: number;
    unique_ips: number;
    countries_count: number;
  };
}

/* --- F4.x India Compliance (DPDP & CERT-In), Retention, Health & Setup --- */
export interface DPDPInventoryItem {
  asset_id: string;
  tenant_id: string;
  hostname: string;
  ips: string[];
  owner: string | null;
  environment: string;
  criticality: number;
  purpose: string;
  data_categories: string[];
  retention_days: number;
  lawful_basis: string;
  open_alerts_count: number;
  last_seen: string | null;
}

export interface DPDPControlItem {
  id: string;
  obligation: string;
  status: 'met' | 'partial' | 'gap';
  evidence: string;
}

export interface DPDPBreachRecord {
  id: string;
  tenant_id: string;
  source_type: string;
  source_id: string | null;
  title: string;
  description: string;
  severity: string;
  status: 'detected' | 'assessed' | 'board_notified' | 'principals_notified' | 'closed' | string;
  affected_assets: string[];
  data_categories: string[];
  affected_principals_count: number;
  detected_at: string;
  certin_deadline_at: string;
  dpb_deadline_at: string;
  principals_deadline_at: string;
  board_notified_at: string | null;
  principals_notified_at: string | null;
  closed_at: string | null;
  notes: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  certin_seconds_remaining: number;
  certin_overdue: boolean;
  dpb_seconds_remaining: number;
  dpb_overdue: boolean;
  principals_seconds_remaining: number;
  principals_overdue: boolean;
}

export interface DPDPConsentRecord {
  id: string;
  tenant_id: string;
  principal_ref: string;
  request_type: 'access' | 'correction' | 'erasure' | 'grievance' | string;
  status: 'open' | 'in_progress' | 'fulfilled' | 'rejected' | string;
  purpose: string;
  details: string;
  due_at: string;
  fulfilled_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  seconds_remaining: number;
  sla_overdue: boolean;
}

export interface DPDPFullSummary extends DPDPSummary {
  generated_at: string;
  fiduciary: Record<string, unknown>;
  inventory: DPDPInventoryItem[];
  breaches: DPDPBreachRecord[];
  consents: DPDPConsentRecord[];
  controls: DPDPControlItem[];
  met_count: number;
  partial_count: number;
}

export interface CertinChecklistItem {
  key: string;
  label: string;
  required_by_certin: boolean;
  description: string;
  event_count: number;
  device_count: number;
  last_seen: string | null;
  selected_in_wizard: boolean;
  status: 'present' | 'stale' | 'missing';
}

export interface RetentionStatus {
  tenant_id: string;
  retention_days: number;
  hot_days: number;
  warm_days: number;
  archive_enabled: boolean;
  last_enforced_at: string | null;
  last_pruned_count: number;
  updated_by: string;
  updated_at: string;
  required_minimum_days: number;
  compliant: boolean;
  cutoff_utc: string;
  audit_logs_preserved: boolean;
  total_events: number;
  oldest_event_at: string | null;
  newest_event_at: string | null;
  expired_events: number;
  dead_letters_count: number;
  audit_logs_count: number;
}

export interface RetentionEnforceProof {
  tenant_id: string;
  retention_days: number;
  compliant: boolean;
  cutoff_utc: string;
  enforced_at: string;
  pruned_events: number;
  pruned_dead_letters: number;
  retained_events: number;
  oldest_event_at: string | null;
  newest_event_at: string | null;
  audit_logs_preserved: boolean;
  audit_logs_count: number;
}

export interface NTPClockSkewSummary {
  status: string;
  system_utc: string;
  threshold_seconds: number;
  clock_skew_events: number;
  affected_devices_count: number;
  affected_devices: Array<{ device_id: string; count: number; latest_at: string }>;
  ntp_recommendation: string;
}

export interface AuditChainProof {
  valid: boolean;
  checked_entries: number;
  triggers_present: boolean;
  head_hash: string | null;
  tampered_ids: number[];
  tenant_id?: string;
  verified_at?: string;
}

export interface SystemHealthResponse {
  status: 'healthy' | 'degraded' | string;
  tenant_id: string;
  checked_at: string;
  disk: {
    path: string;
    total_bytes: number;
    used_bytes: number;
    free_bytes: number;
    used_percent: number;
  };
  memory: {
    total_bytes: number | null;
    available_bytes: number | null;
    used_percent: number | null;
  };
  database: {
    backend: string;
    mode: string;
    size_bytes: number;
    query_latency_ms: number;
  };
  ingest: {
    total_events: number;
    events_24h: number;
    events_per_minute_24h: number;
    dead_letters_count: number;
    open_alerts: number;
  };
  devices: {
    total: number;
    by_status: Record<DeviceStatus, number>;
  };
  ca_mtls: {
    mtls_enforced: boolean;
    ca_files_present: boolean;
    active_device_certs: number;
    expiring_soon_certs: number;
  };
  ntp: NTPClockSkewSummary;
  retention: {
    retention_days: number;
    compliant: boolean;
    last_enforced_at: string | null;
  };
  audit_chain: {
    valid: boolean;
    checked_entries: number;
    tampered_ids: number[];
  };
}

export interface SetupWizardState {
  tenant_id: string;
  completed: boolean;
  current_step: number;
  steps: Record<string, boolean>;
  auto_checks: {
    admin_mfa: boolean;
    retention_180d: boolean;
    dpdp_fiduciary: boolean;
    first_device: boolean;
    alert_channel: boolean;
  };
  selected_sources: string[];
  fiduciary: {
    organization_name?: string;
    dpo_name?: string;
    dpo_email?: string;
  };
  retention_days: number;
  retention_compliant: boolean;
  onboarding_snippets: {
    linux_enroll: string;
    linux_ship: string;
    windows_enroll: string;
    windows_ship: string;
  };
  updated_by: string;
  updated_at: string;
}

/* --- F6.4 Notifications --- */
export type NotificationChannelType = 'webhook' | 'email' | 'slack' | 'telegram' | 'whatsapp';

export interface NotificationChannelRecord {
  id: string;
  tenant_id: string;
  name: string;
  channel_type: NotificationChannelType;
  enabled: boolean;
  config: Record<string, unknown>;
  has_secrets: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationRuleRecord {
  id: string;
  tenant_id: string;
  name: string;
  channel_id: string;
  enabled: boolean;
  severities: string[];
  rule_ids: string[];
  asset_tags: string[];
  throttle_max_count: number;
  throttle_window_seconds: number;
  created_at: string;
  updated_at: string;
}

export interface NotificationDeliveryRecord {
  id: string;
  tenant_id: string;
  channel_id: string;
  rule_id: string | null;
  channel_type: NotificationChannelType | string;
  dedup_key: string;
  target_type: string;
  target_id: string;
  status: 'sent' | 'throttled' | 'failed' | string;
  payload: Record<string, unknown>;
  error_message: string | null;
  attempts: number;
  created_at: string;
}
