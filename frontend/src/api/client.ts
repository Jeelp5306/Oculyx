import type {
  AlertDetail,
  AlertRecord,
  AlertStatus,
  AuditEntry,
  AuthUser,
  DeviceOS,
  DeviceRecord,
  DeviceType,
  EnrolmentTokenResponse,
  LogFilters,
  NormalizedEvent,
  RuleRecord,
  RuleStatus,
  RuleTestResponse,
  Severity,
  StatsResponse,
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

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function request<T>(
  path: string,
  options: RequestInit & { skipAuthRedirect?: boolean } = {},
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (method !== 'GET' && method !== 'HEAD' && inMemoryCsrfToken) {
    headers.set('X-CSRF-Token', inMemoryCsrfToken);
  }

  const res = await fetch(path, {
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
    });
  },

  async verifyMfa(
    challengeToken: string,
    code: string,
  ): Promise<{ user: AuthUser; csrf_token: string }> {
    const res = await request<{ user: AuthUser; csrf_token: string }>('/v1/auth/mfa', {
      method: 'POST',
      body: JSON.stringify({ challenge_token: challengeToken, code }),
      skipAuthRedirect: true,
    });
    setCsrfToken(res.csrf_token);
    return res;
  },

  async me(): Promise<{ username: string; role: AuthUser['role']; csrf_token: string }> {
    const res = await request<{ username: string; role: AuthUser['role']; csrf_token: string }>(
      '/v1/auth/me',
      { skipAuthRedirect: true },
    );
    setCsrfToken(res.csrf_token);
    return res;
  },

  async logout(): Promise<void> {
    try {
      await request('/v1/auth/logout', { method: 'POST', skipAuthRedirect: true });
    } finally {
      setCsrfToken(null);
    }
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
