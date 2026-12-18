import type {
  AlertDetail,
  AlertRecord,
  AlertStatus,
  AssetDetail,
  AssetRecord,
  AuditChainProof,
  AuditEntry,
  AuthUser,
  BaselineEvaluateResponse,
  BaselineRecord,
  CaseDetail,
  CaseNoteRecord,
  CaseRecord,
  CaseReportJSON,
  CaseResolutionType,
  CaseStatus,
  CertinChecklistItem,
  CertinSummary,
  DashboardLayoutData,
  DashboardLayoutRecord,
  DeviceOS,
  DeviceRecord,
  DeviceType,
  DevicePurgeSummary,
  UserMutationResponse,
  UserRecord,
  UserRole,
  DPDPBreachRecord,
  DPDPConsentRecord,
  DPDPFullSummary,
  DSLSearchResponse,
  EnrolmentTokenResponse,
  EntityProfile,
  EntityTimelineResponse,
  EntityType,
  ExplanationResponse,
  IncidentDetail,
  IncidentRecord,
  IncidentSplitResponse,
  IncidentStatus,
  IntelConnectorRecord,
  IOCRecord,
  LogFilters,
  MitreCoverageResponse,
  NLSearchResponse,
  NormalizedEvent,
  NotificationChannelRecord,
  NotificationChannelType,
  NotificationDeliveryRecord,
  NotificationRuleRecord,
  PlaybookAllowlistEntry,
  PlaybookRecord,
  PlaybookRunRecord,
  PlaybookStep,
  QueryDSL,
  RetentionEnforceProof,
  RetentionStatus,
  RuleExclusion,
  RuleRecord,
  RuleReplaySummary,
  RuleStatus,
  RuleTestResponse,
  SavedSearchRecord,
  SetupWizardState,
  Severity,
  SigmaBulkEnableResponse,
  SigmaImportResponse,
  StatsResponse,
  SystemHealthResponse,
  TenantRecord,
  ThreatMapResponse,
} from '../types';

export class ApiError extends Error {
  status: number;
  code: string;
  requestId: string | null;
  retryAfter: number | null;

  constructor(
    status: number,
    code: string,
    message: string,
    requestId: string | null = null,
    retryAfter: number | null = null,
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryAfter = retryAfter;
  }
}

let inMemoryCsrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;
let activeTenantId: string | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function setActiveTenantId(tenantId: string | null): void {
  activeTenantId = tenantId && tenantId.trim() ? tenantId.trim() : null;
}

function appendTenantParam(path: string): string {
  if (!activeTenantId) return path;
  if (path.startsWith('/v1/auth/') || path === '/v1/tenants') return path;
  if (path.includes('tenant_id=')) return path;
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}tenant_id=${encodeURIComponent(activeTenantId)}`;
}

async function request<T>(
  path: string,
  options: RequestInit & { skipAuthRedirect?: boolean; skipTenantParam?: boolean } = {},
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (method !== 'GET' && method !== 'HEAD' && inMemoryCsrfToken) {
    headers.set('X-CSRF-Token', inMemoryCsrfToken);
  }

  const finalPath = options.skipTenantParam ? path : appendTenantParam(path);

  const res = await fetch(finalPath, {
    ...options,
    method,
    headers,
    credentials: 'same-origin',
  });

  if (!res.ok) {
    let code = 'request_failed';
    let message = `Request failed (${res.status})`;
    let requestId: string | null = null;
    try {
      const data = await res.json();
      if (data?.error) {
        code = data.error.code || code;
        message = data.error.message || message;
        requestId = data.error.request_id || null;
      }
    } catch {
      // Non-JSON error body
    }
    const retryHeader = res.headers.get('Retry-After');
    const retryAfter = retryHeader ? Number.parseInt(retryHeader, 10) : null;

    if (res.status === 401 && !options.skipAuthRedirect && unauthorizedHandler) {
      inMemoryCsrfToken = null;
      unauthorizedHandler();
    }
    throw new ApiError(res.status, code, message, requestId, Number.isNaN(retryAfter) ? null : retryAfter);
  }

  return (await res.json()) as T;
}

async function requestBlob(
  path: string,
  fallbackFilename: string,
): Promise<{ blob: Blob; filename: string }> {
  const finalPath = appendTenantParam(path);
  const res = await fetch(finalPath, {
    method: 'GET',
    credentials: 'same-origin',
  });
  if (!res.ok) {
    let code = 'request_failed';
    let message = `Download failed (${res.status})`;
    let requestId: string | null = null;
    try {
      const data = await res.json();
      if (data?.error) {
        code = data.error.code || code;
        message = data.error.message || message;
        requestId = data.error.request_id || null;
      }
    } catch {
      // Non-JSON error body
    }
    if (res.status === 401 && unauthorizedHandler) {
      inMemoryCsrfToken = null;
      unauthorizedHandler();
    }
    throw new ApiError(res.status, code, message, requestId);
  }
  const cd = res.headers.get('Content-Disposition') || '';
  const match = /filename="([^"]+)"/i.exec(cd);
  return {
    blob: await res.blob(),
    filename: match ? match[1] : fallbackFilename,
  };
}

export const api = {
  async login(username: string, password: string): Promise<{ mfa_required: boolean; challenge_token: string }> {
    return request('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
      skipAuthRedirect: true,
      skipTenantParam: true,
    });
  },

  async verifyMfa(
    challengeToken: string,
    code: string,
  ): Promise<{ user: AuthUser; tenant_id?: string; csrf_token: string }> {
    const res = await request<{ user: AuthUser; tenant_id?: string; csrf_token: string }>('/v1/auth/mfa', {
      method: 'POST',
      body: JSON.stringify({ challenge_token: challengeToken, code }),
      skipAuthRedirect: true,
      skipTenantParam: true,
    });
    setCsrfToken(res.csrf_token);
    return res;
  },

  async me(): Promise<{ username: string; role: AuthUser['role']; tenant_id?: string; csrf_token: string }> {
    const res = await request<{
      username: string;
      role: AuthUser['role'];
      tenant_id?: string;
      csrf_token: string;
    }>('/v1/auth/me', { skipAuthRedirect: true, skipTenantParam: true });
    setCsrfToken(res.csrf_token);
    return res;
  },

  async logout(): Promise<void> {
    try {
      await request('/v1/auth/logout', { method: 'POST', skipAuthRedirect: true, skipTenantParam: true });
    } finally {
      setCsrfToken(null);
      setActiveTenantId(null);
    }
  },

  getTenants(): Promise<{ items: TenantRecord[] }> {
    return request('/v1/tenants', { skipTenantParam: true });
  },

  getStats(from: string, to: string): Promise<StatsResponse> {
    const params = new URLSearchParams({ from, to });
    return request(`/v1/stats?${params.toString()}`);
  },

  getEvents(params: {
    from: string;
    to: string;
    filters: LogFilters;
    limit?: number;
    cursor?: string | null;
  }): Promise<{ items: NormalizedEvent[]; next_cursor: string | null }> {
    const qs = new URLSearchParams({
      from: params.from,
      to: params.to,
      limit: String(params.limit ?? 50),
    });
    const { filters } = params;
    if (filters.severity) qs.set('severity', filters.severity);
    if (filters.os) qs.set('os', filters.os);
    if (filters.device_id.trim()) qs.set('device_id', filters.device_id.trim());
    if (filters.user.trim()) qs.set('user', filters.user.trim());
    if (filters.src_ip.trim()) qs.set('src_ip', filters.src_ip.trim());
    if (filters.event_code.trim()) qs.set('event_code', filters.event_code.trim());
    if (filters.q.trim()) qs.set('q', filters.q.trim());
    if (params.cursor) qs.set('cursor', params.cursor);
    return request(`/v1/events?${qs.toString()}`);
  },

  getAlerts(params: {
    severity?: Severity | '';
    status?: AlertStatus | '';
    device_id?: string;
  } = {}): Promise<{ counts: Record<Severity, number>; items: AlertRecord[] }> {
    const qs = new URLSearchParams();
    if (params.severity) qs.set('severity', params.severity);
    if (params.status) qs.set('status', params.status);
    if (params.device_id) qs.set('device_id', params.device_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/alerts${suffix}`);
  },

  getAlertDetail(alertId: string): Promise<AlertDetail> {
    return request(`/v1/alerts/${encodeURIComponent(alertId)}`);
  },

  updateAlert(
    alertId: string,
    body: {
      version: number;
      status?: AlertStatus;
      assignee?: string;
      reason?: string;
      comment?: string;
    },
  ): Promise<AlertRecord> {
    return request(`/v1/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  explainAlert(alertId: string, refresh = false): Promise<ExplanationResponse> {
    const qs = refresh ? '?refresh=true' : '';
    return request(`/v1/alerts/${encodeURIComponent(alertId)}/explain${qs}`, {
      method: 'POST',
    });
  },

  /* --- Incidents (F1.1 + F1.3) --- */
  getIncidents(params: {
    status?: IncidentStatus | '';
    severity?: Severity | '';
    q?: string;
    limit?: number;
  } = {}): Promise<{ items: IncidentRecord[] }> {
    const qs = new URLSearchParams();
    if (params.status) qs.set('status', params.status);
    if (params.severity) qs.set('severity', params.severity);
    if (params.q?.trim()) qs.set('q', params.q.trim());
    if (params.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/incidents${suffix}`);
  },

  getIncidentDetail(incidentId: string): Promise<IncidentDetail> {
    return request(`/v1/incidents/${encodeURIComponent(incidentId)}`);
  },

  updateIncident(
    incidentId: string,
    body: { status?: IncidentStatus; title?: string },
  ): Promise<IncidentRecord> {
    return request(`/v1/incidents/${encodeURIComponent(incidentId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  mergeIncidents(targetId: string, sourceIds: string[]): Promise<IncidentRecord> {
    return request(`/v1/incidents/${encodeURIComponent(targetId)}/merge`, {
      method: 'POST',
      body: JSON.stringify({ source_ids: sourceIds }),
    });
  },

  splitIncident(
    incidentId: string,
    alertIds: string[],
    title?: string,
  ): Promise<IncidentSplitResponse> {
    return request(`/v1/incidents/${encodeURIComponent(incidentId)}/split`, {
      method: 'POST',
      body: JSON.stringify({ alert_ids: alertIds, ...(title?.trim() ? { title: title.trim() } : {}) }),
    });
  },

  explainIncident(incidentId: string, refresh = false): Promise<ExplanationResponse> {
    const qs = refresh ? '?refresh=true' : '';
    return request(`/v1/incidents/${encodeURIComponent(incidentId)}/explain${qs}`, {
      method: 'POST',
    });
  },

  /* --- Entities (F1.2) --- */
  getEntityProfile(type: EntityType, value: string, limit = 500): Promise<EntityProfile> {
    return request(
      `/v1/entities/${encodeURIComponent(type)}/${encodeURIComponent(value)}?limit=${limit}`,
    );
  },

  getEntityTimeline(
    type: EntityType,
    value: string,
    order: 'asc' | 'desc' = 'asc',
    limit = 500,
  ): Promise<EntityTimelineResponse> {
    return request(
      `/v1/entities/${encodeURIComponent(type)}/${encodeURIComponent(value)}/timeline?order=${order}&limit=${limit}`,
    );
  },

  /* --- Search & Saved Searches (F1.4, F6.2) --- */
  nlSearch(text: string): Promise<NLSearchResponse> {
    return request('/v1/search/nl', {
      method: 'POST',
      body: JSON.stringify({ text }),
    });
  },

  dslSearch(dsl: QueryDSL): Promise<DSLSearchResponse> {
    return request('/v1/search', {
      method: 'POST',
      body: JSON.stringify({ dsl }),
    });
  },

  getSavedSearches(): Promise<{ items: SavedSearchRecord[] }> {
    return request('/v1/saved-searches');
  },

  createSavedSearch(body: {
    name: string;
    dsl: QueryDSL;
    shared: boolean;
    pin_as_widget: boolean;
  }): Promise<SavedSearchRecord> {
    return request('/v1/saved-searches', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  deleteSavedSearch(searchId: string): Promise<{ deleted: boolean; id: string }> {
    return request(`/v1/saved-searches/${encodeURIComponent(searchId)}`, {
      method: 'DELETE',
    });
  },

  /* --- Dashboard Layouts (F6.2) --- */
  getLayouts(): Promise<{ items: DashboardLayoutRecord[] }> {
    return request('/v1/layouts');
  },

  upsertLayout(body: {
    id?: string;
    name: string;
    layout: DashboardLayoutData;
    shared: boolean;
  }): Promise<DashboardLayoutRecord> {
    return request('/v1/layouts', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  },

  /* --- Cases & Compliance Summaries --- */
  getCases(params: { status?: CaseStatus | ''; severity?: Severity | ''; assignee?: string; limit?: number } = {}): Promise<{ items: CaseRecord[] }> {
    const qs = new URLSearchParams({ limit: String(params.limit ?? 200) });
    if (params.status) qs.set('status', params.status);
    if (params.severity) qs.set('severity', params.severity);
    if (params.assignee?.trim()) qs.set('assignee', params.assignee.trim());
    return request(`/v1/cases?${qs.toString()}`);
  },

  createCase(body: {
    title: string;
    description?: string;
    severity: Severity;
    assignee?: string | null;
    tags?: string[];
    incident_id?: string | null;
    alert_ids?: string[];
  }): Promise<CaseRecord> {
    return request('/v1/cases', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getCaseDetail(caseId: string): Promise<CaseDetail> {
    return request(`/v1/cases/${encodeURIComponent(caseId)}`);
  },

  updateCase(
    caseId: string,
    body: {
      title?: string;
      description?: string;
      severity?: Severity;
      status?: CaseStatus;
      assignee?: string;
      tags?: string[];
      resolution_type?: CaseResolutionType;
      resolution_notes?: string;
      apply_exclusion?: boolean;
    },
  ): Promise<CaseRecord> {
    return request(`/v1/cases/${encodeURIComponent(caseId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  addCaseNote(
    caseId: string,
    body: { body: string; note_type?: string },
  ): Promise<CaseNoteRecord> {
    return request(`/v1/cases/${encodeURIComponent(caseId)}/notes`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  checkCaseSlas(): Promise<{
    checked: number;
    newly_breached: CaseRecord[];
    all_breached: CaseRecord[];
  }> {
    return request('/v1/cases/check-sla', { method: 'POST' });
  },

  getCaseReportJson(
    caseId: string,
    template: 'technical' | 'management' | 'compliance' = 'technical',
  ): Promise<CaseReportJSON> {
    return request(
      `/v1/cases/${encodeURIComponent(caseId)}/report?template=${encodeURIComponent(template)}&format=json`,
    );
  },

  downloadCaseReport(
    caseId: string,
    template: 'technical' | 'management' | 'compliance',
    format: 'json' | 'markdown' | 'html' | 'pdf',
  ): Promise<{ blob: Blob; filename: string }> {
    const ext = format === 'markdown' ? 'md' : format;
    return requestBlob(
      `/v1/cases/${encodeURIComponent(caseId)}/report?template=${encodeURIComponent(template)}&format=${encodeURIComponent(format)}`,
      `case-${caseId}-${template}.${ext}`,
    );
  },

  getDpdpSummary(): Promise<DPDPFullSummary> {
    return request('/v1/compliance/dpdp/summary');
  },

  getCertinSummary(): Promise<CertinSummary> {
    return request('/v1/compliance/certin/summary');
  },

  /* --- Detection: Sigma, MITRE, Replay, Exclusions, Baselines --- */
  importSigmaYaml(yamlText: string, status: RuleStatus = 'active'): Promise<SigmaImportResponse> {
    return request(`/v1/rules/sigma/import?status=${encodeURIComponent(status)}`, {
      method: 'POST',
      body: JSON.stringify({ yaml: yamlText, status }),
    });
  },

  importSigmaFile(file: File, status: RuleStatus = 'active'): Promise<SigmaImportResponse> {
    const form = new FormData();
    form.append('file', file);
    form.append('status', status);
    return request(`/v1/rules/sigma/import?status=${encodeURIComponent(status)}`, {
      method: 'POST',
      body: form,
    });
  },

  bulkEnableSigma(body: {
    logsource?: Record<string, string>;
    tag?: string;
    status: RuleStatus;
  }): Promise<SigmaBulkEnableResponse> {
    return request('/v1/rules/sigma/bulk-enable', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getMitreCoverage(params: { sources?: string[]; recent_hours?: number } = {}): Promise<MitreCoverageResponse> {
    const qs = new URLSearchParams({ format: 'json' });
    if (params.sources && params.sources.length > 0) {
      qs.set('sources', params.sources.join(','));
    }
    if (params.recent_hours) {
      qs.set('recent_hours', String(params.recent_hours));
    }
    return request(`/v1/mitre/coverage?${qs.toString()}`);
  },

  replayHistoricalRule(body: {
    rule_id?: string;
    rule?: Record<string, unknown>;
    days?: number;
    from?: string;
    to?: string;
    sample_limit?: number;
  }): Promise<RuleReplaySummary> {
    return request('/v1/rules/replay', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  addRuleExclusion(ruleId: string, body: RuleExclusion): Promise<RuleRecord> {
    return request(`/v1/rules/${encodeURIComponent(ruleId)}/exclusions`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getBaselines(params: {
    entity_type?: string;
    entity_id?: string;
    metric?: string;
    learning_days?: number;
  } = {}): Promise<{ items: BaselineRecord[]; learning_days: number }> {
    const qs = new URLSearchParams();
    if (params.entity_type) qs.set('entity_type', params.entity_type);
    if (params.entity_id) qs.set('entity_id', params.entity_id);
    if (params.metric) qs.set('metric', params.metric);
    if (params.learning_days) qs.set('learning_days', String(params.learning_days));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/baselines${suffix}`);
  },

  evaluateBaselines(body: {
    days: number;
    learning_days: number;
    sensitivity: number;
    tz_offset_minutes?: number;
    tz_label?: string;
  }): Promise<BaselineEvaluateResponse> {
    return request('/v1/baselines/evaluate', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  markBaselineExpected(body: {
    entity_type: string;
    entity_id: string;
    metric: string;
    value: string | number;
    learning_days?: number;
  }): Promise<BaselineRecord> {
    return request('/v1/baselines/expected', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  /* --- Playbooks & Safety Allowlist (F3.1) --- */
  getPlaybooks(): Promise<{ items: PlaybookRecord[] }> {
    return request('/v1/playbooks');
  },

  createPlaybook(body: {
    name: string;
    trigger: { rule_ids?: string[]; severities?: string[]; entity_types?: string[] };
    steps: PlaybookStep[];
    enabled: boolean;
    auto_approve: boolean;
  }): Promise<PlaybookRecord> {
    return request('/v1/playbooks', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  runPlaybook(
    playbookId: string,
    body: {
      target?: string;
      target_type?: string;
      alert_id?: string;
      incident_id?: string;
      dry_run: boolean;
      require_approval?: boolean;
    },
  ): Promise<PlaybookRunRecord> {
    return request(`/v1/playbooks/${encodeURIComponent(playbookId)}/run`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getPlaybookRuns(status?: string): Promise<{ items: PlaybookRunRecord[] }> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : '';
    return request(`/v1/playbook-runs${qs}`);
  },

  approvePlaybookRun(runId: string, comment?: string): Promise<PlaybookRunRecord> {
    return request(`/v1/playbook-runs/${encodeURIComponent(runId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ confirm: true, ...(comment ? { comment } : {}) }),
    });
  },

  rollbackPlaybookRun(runId: string, reason?: string): Promise<PlaybookRunRecord> {
    return request(`/v1/playbook-runs/${encodeURIComponent(runId)}/rollback`, {
      method: 'POST',
      body: JSON.stringify(reason ? { reason } : {}),
    });
  },

  getPlaybookAllowlist(): Promise<{ items: PlaybookAllowlistEntry[] }> {
    return request('/v1/playbooks/allowlist');
  },

  addPlaybookAllowlist(body: {
    entity_type: string;
    value: string;
    reason: string;
  }): Promise<PlaybookAllowlistEntry> {
    return request('/v1/playbooks/allowlist', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  /* --- Assets, Threat Intel & Geo Map (F5.x) --- */
  getAssets(params: {
    unknown_only?: boolean;
    environment?: string;
    asset_type?: string;
    min_criticality?: number;
    q?: string;
  } = {}): Promise<{ items: AssetRecord[] }> {
    const qs = new URLSearchParams();
    if (params.unknown_only) qs.set('unknown_only', 'true');
    if (params.environment) qs.set('environment', params.environment);
    if (params.asset_type) qs.set('asset_type', params.asset_type);
    if (params.min_criticality) qs.set('min_criticality', String(params.min_criticality));
    if (params.q?.trim()) qs.set('q', params.q.trim());
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/assets${suffix}`);
  },

  getAssetDetail(assetId: string): Promise<AssetDetail> {
    return request(`/v1/assets/${encodeURIComponent(assetId)}`);
  },

  createAsset(body: {
    hostname: string;
    ips: string[];
    owner?: string | null;
    os: string;
    asset_type: string;
    environment: string;
    criticality: number;
    tags: string[];
    holds_personal_data: boolean;
    is_known: boolean;
  }): Promise<AssetRecord> {
    return request('/v1/assets', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateAsset(
    assetId: string,
    body: Partial<{
      hostname: string;
      ips: string[];
      owner: string | null;
      os: string;
      asset_type: string;
      environment: string;
      criticality: number;
      tags: string[];
      holds_personal_data: boolean;
      is_known: boolean;
    }>,
  ): Promise<AssetRecord> {
    return request(`/v1/assets/${encodeURIComponent(assetId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  importAssetsCsv(csv: string): Promise<{ imported: number; items: AssetRecord[] }> {
    return request('/v1/assets/import', {
      method: 'POST',
      body: JSON.stringify({ csv }),
    });
  },

  getIocs(params: {
    indicator_type?: string;
    source?: string;
    min_confidence?: number;
    q?: string;
    active_only?: boolean;
  } = {}): Promise<{ items: IOCRecord[] }> {
    const qs = new URLSearchParams();
    if (params.indicator_type) qs.set('indicator_type', params.indicator_type);
    if (params.source) qs.set('source', params.source);
    if (params.min_confidence !== undefined) qs.set('min_confidence', String(params.min_confidence));
    if (params.q?.trim()) qs.set('q', params.q.trim());
    if (params.active_only) qs.set('active_only', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/intel/iocs${suffix}`);
  },

  createIoc(body: {
    indicator_type: string;
    indicator: string;
    source: string;
    confidence: number;
    tags: string[];
    ttl_seconds: number;
  }): Promise<IOCRecord> {
    return request('/v1/intel/iocs', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  importIntel(body: {
    format: 'csv' | 'stix';
    csv?: string;
    bundle?: Record<string, unknown>;
    source?: string;
  }): Promise<{ imported: number; items: IOCRecord[] }> {
    return request('/v1/intel/import', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getIntelConnectors(): Promise<{ items: IntelConnectorRecord[]; supported_providers: string[] }> {
    return request('/v1/intel/connectors');
  },

  updateIntelConnector(
    provider: string,
    body: {
      enabled: boolean;
      api_key?: string;
      clear_api_key?: boolean;
      base_url?: string | null;
      rate_limit_per_min: number;
      ttl_seconds: number;
    },
  ): Promise<IntelConnectorRecord> {
    return request(`/v1/intel/connectors/${encodeURIComponent(provider)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  },

  getThreatMap(params: {
    window?: string;
    severity?: Severity | '';
    event_type?: string;
    demo?: boolean;
  } = {}): Promise<ThreatMapResponse> {
    const qs = new URLSearchParams();
    if (params.window) qs.set('window', params.window);
    if (params.severity) qs.set('severity', params.severity);
    if (params.event_type?.trim()) qs.set('event_type', params.event_type.trim());
    if (params.demo) qs.set('demo', 'true');
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/v1/threat-map${suffix}`);
  },

  /* --- India Compliance (DPDP & CERT-In), Retention, Health & Setup Wizard --- */
  createDpdpBreach(body: {
    title: string;
    description?: string;
    severity?: Severity;
    affected_assets?: string[];
    data_categories?: string[];
    affected_principals_count?: number;
    notes?: string;
  }): Promise<DPDPBreachRecord> {
    return request('/v1/compliance/dpdp/breaches', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateDpdpBreach(
    breachId: string,
    body: {
      status?: string;
      severity?: string;
      affected_principals_count?: number;
      notes?: string;
    },
  ): Promise<DPDPBreachRecord> {
    return request(`/v1/compliance/dpdp/breaches/${encodeURIComponent(breachId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  createDpdpConsent(body: {
    principal_ref: string;
    request_type: string;
    purpose?: string;
    details?: string;
    due_days?: number;
  }): Promise<DPDPConsentRecord> {
    return request('/v1/compliance/dpdp/consents', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateDpdpConsent(
    requestId: string,
    body: { status?: string; details?: string },
  ): Promise<DPDPConsentRecord> {
    return request(`/v1/compliance/dpdp/consents/${encodeURIComponent(requestId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  downloadDpdpReadiness(format: 'json' | 'markdown' | 'html'): Promise<{ blob: Blob; filename: string }> {
    const ext = format === 'markdown' ? 'md' : format;
    return requestBlob(
      `/v1/compliance/dpdp/export?format=${encodeURIComponent(format)}`,
      `dpdp-readiness.${ext}`,
    );
  },

  getCertinChecklist(): Promise<{ items: CertinChecklistItem[]; completeness_percent: number; required_completeness_percent: number; missing_required_sources: string[] }> {
    return request('/v1/compliance/certin/checklist');
  },

  downloadCertinReport(
    targetId: string,
    format: 'json' | 'markdown' | 'html',
    category?: string,
  ): Promise<{ blob: Blob; filename: string }> {
    const ext = format === 'markdown' ? 'md' : format;
    const catQs = category ? `&category=${encodeURIComponent(category)}` : '';
    return requestBlob(
      `/v1/compliance/certin/report/${encodeURIComponent(targetId)}?format=${encodeURIComponent(format)}${catQs}`,
      `certin-report-${targetId}.${ext}`,
    );
  },

  getCertinAuditProof(): Promise<AuditChainProof> {
    return request('/v1/compliance/certin/audit-proof');
  },

  getRetentionStatus(): Promise<RetentionStatus> {
    return request('/v1/compliance/retention');
  },

  updateRetention(body: {
    retention_days: number;
    hot_days?: number;
    warm_days?: number;
    archive_enabled: boolean;
  }): Promise<RetentionStatus> {
    return request('/v1/compliance/retention', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  },

  enforceRetention(): Promise<RetentionEnforceProof> {
    return request('/v1/compliance/retention/enforce', { method: 'POST' });
  },

  getSystemHealth(): Promise<SystemHealthResponse> {
    return request('/v1/system/health');
  },

  getSetupWizard(): Promise<SetupWizardState> {
    return request('/v1/setup/wizard');
  },

  updateSetupWizard(body: {
    completed?: boolean;
    current_step?: number;
    steps?: Record<string, boolean>;
    selected_sources?: string[];
    fiduciary?: Record<string, string>;
    retention_days?: number;
  }): Promise<SetupWizardState> {
    return request('/v1/setup/wizard', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  /* --- Notifications (F6.4) --- */
  getNotificationChannels(): Promise<{ items: NotificationChannelRecord[] }> {
    return request('/v1/notifications/channels');
  },

  createNotificationChannel(body: {
    name: string;
    channel_type: NotificationChannelType;
    enabled: boolean;
    config: Record<string, unknown>;
  }): Promise<NotificationChannelRecord> {
    return request('/v1/notifications/channels', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateNotificationChannel(
    channelId: string,
    body: {
      name: string;
      channel_type: NotificationChannelType;
      enabled: boolean;
      config: Record<string, unknown>;
    },
  ): Promise<NotificationChannelRecord> {
    return request(`/v1/notifications/channels/${encodeURIComponent(channelId)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  },

  deleteNotificationChannel(channelId: string): Promise<{ deleted: boolean; id: string }> {
    return request(`/v1/notifications/channels/${encodeURIComponent(channelId)}`, {
      method: 'DELETE',
    });
  },

  getNotificationRules(): Promise<{ items: NotificationRuleRecord[] }> {
    return request('/v1/notifications/rules');
  },

  createNotificationRule(body: {
    name: string;
    channel_id: string;
    enabled: boolean;
    severities: string[];
    rule_ids: string[];
    asset_tags: string[];
    throttle_max_count: number;
    throttle_window_seconds: number;
  }): Promise<NotificationRuleRecord> {
    return request('/v1/notifications/rules', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  deleteNotificationRule(ruleId: string): Promise<{ deleted: boolean; id: string }> {
    return request(`/v1/notifications/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    });
  },

  getNotificationDeliveries(params: {
    channel_id?: string;
    status?: string;
    limit?: number;
  } = {}): Promise<{ items: NotificationDeliveryRecord[] }> {
    const qs = new URLSearchParams({ limit: String(params.limit ?? 200) });
    if (params.channel_id) qs.set('channel_id', params.channel_id);
    if (params.status) qs.set('status', params.status);
    return request(`/v1/notifications/deliveries?${qs.toString()}`);
  },

  sendTestNotification(body: {
    title: string;
    severity: string;
    story: string;
    target_type: string;
    target_id: string;
    channel_id?: string;
    dedup_key?: string;
  }): Promise<{ deliveries: NotificationDeliveryRecord[] }> {
    return request('/v1/notifications/send', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getDevices(): Promise<{ items: DeviceRecord[] }> {
    return request('/v1/devices');
  },

  createDeviceToken(body: {
    device_type: DeviceType;
    is_crown_jewel: boolean;
    ttl_seconds: number;
  }): Promise<EnrolmentTokenResponse> {
    return request('/v1/devices/tokens', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  revokeDevice(deviceId: string): Promise<{ device: DeviceRecord }> {
    return request(`/v1/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE',
    });
  },

  deleteDevice(deviceId: string): Promise<{ deleted: boolean; purged: DevicePurgeSummary }> {
    return request(`/v1/devices/${encodeURIComponent(deviceId)}?purge=true`, {
      method: 'DELETE',
    });
  },

  purgeAllDevices(): Promise<{ purged: DevicePurgeSummary }> {
    return request('/v1/devices?confirm=true', { method: 'DELETE' });
  },

  getUsers(): Promise<{ items: UserRecord[] }> {
    return request('/v1/users');
  },

  createUser(body: {
    username: string;
    password: string;
    role: UserRole;
  }): Promise<UserMutationResponse> {
    return request('/v1/users', { method: 'POST', body: JSON.stringify(body) });
  },

  updateUser(
    username: string,
    body: { role?: UserRole; password?: string; reset_mfa?: boolean },
  ): Promise<UserMutationResponse> {
    return request(`/v1/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  deleteUser(username: string): Promise<{ deleted: boolean; username: string }> {
    return request(`/v1/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
  },

  getRules(): Promise<{ items: RuleRecord[]; rules_version: number }> {
    return request('/v1/rules');
  },

  createRule(body: {
    id?: string;
    title: string;
    status: RuleStatus;
    severity: Severity;
    attack: string[];
    data_source: string[];
    condition: string;
    group_by: string[];
    window_seconds: number | null;
    threshold: number;
    false_positives: string[];
    playbook: string;
  }): Promise<RuleRecord> {
    return request('/v1/rules', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  updateRule(
    ruleId: string,
    body: Partial<{
      title: string;
      status: RuleStatus;
      severity: Severity;
      attack: string[];
      data_source: string[];
      condition: string;
      group_by: string[];
      window_seconds: number | null;
      threshold: number;
      false_positives: string[];
      playbook: string;
    }>,
  ): Promise<RuleRecord> {
    return request(`/v1/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  },

  testRule(body: {
    rule_id?: string;
    rule?: Record<string, unknown>;
    events: unknown[];
    is_crown_jewel: boolean;
  }): Promise<RuleTestResponse> {
    return request('/v1/rules/test', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  },

  getAuditLogs(limit = 100): Promise<{ items: AuditEntry[] }> {
    return request(`/v1/audit?limit=${limit}`);
  },
};

export type { DeviceOS };
