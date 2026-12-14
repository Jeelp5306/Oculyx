import type {
  AlertDetail,
  AlertRecord,
  AlertStatus,
  AuditEntry,
  AuthUser,
  CaseSummaryRecord,
  CertinSummary,
  DashboardLayoutData,
  DashboardLayoutRecord,
  DeviceOS,
  DeviceRecord,
  DeviceType,
  DPDPSummary,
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
  LogFilters,
  NLSearchResponse,
  NormalizedEvent,
  QueryDSL,
  RuleRecord,
  RuleStatus,
  RuleTestResponse,
  SavedSearchRecord,
  Severity,
  StatsResponse,
  TenantRecord,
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

export function getActiveTenantId(): string | null {
  return activeTenantId;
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
  if (options.body && !headers.has('Content-Type')) {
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

  /* --- Persona Home Summaries (Cases & Compliance) --- */
  getCases(): Promise<{ items: CaseSummaryRecord[] }> {
    return request('/v1/cases?limit=200');
  },

  getDpdpSummary(): Promise<DPDPSummary> {
    return request('/v1/compliance/dpdp/summary');
  },

  getCertinSummary(): Promise<CertinSummary> {
    return request('/v1/compliance/certin/summary');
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
