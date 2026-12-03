// Typed client for the RemoteDesk API. All requests are same-origin; state
// changes carry the CSRF token issued at sign-in.

export type Protocol = 'ssh' | 'rdp' | 'vnc' | 'web'

export interface User {
  id: number
  email: string
  username: string
  role: 'user' | 'admin'
  is_active: boolean
  max_sessions: number | null
  mfa_enabled: boolean
  previews_enabled: boolean
  locked_until: number
  last_login_at: number
  created_at: number
}

export interface Connection {
  id: number
  name: string
  description: string
  protocol: Protocol
  hostname: string
  port: number
  username: string
  options: Record<string, any>
  is_favorite: boolean
  last_connected_at: number
  created_at: number
  updated_at: number
  has_password: boolean
  has_private_key: boolean
  preview_at: number
  web_host?: string
}

export interface ConnectionInput {
  name: string
  description: string
  protocol: Protocol
  hostname: string
  port: number
  username: string
  password?: string
  private_key?: string
  passphrase?: string
  clear_password?: boolean
  clear_private_key?: boolean
  options: Record<string, any>
  is_favorite: boolean
}

export interface ConnStatus { state: 'online' | 'offline' | 'blocked'; latency_ms?: number; detail?: string }

export interface SessionRow {
  id: string
  user_id: number
  username?: string
  connection_id: number | null
  connection_name: string
  protocol: Protocol
  status: string
  started_at: number
  ended_at: number
  last_activity_at: number
  disconnect_reason: string
  source_ip: string
  init_ms: number
}

export interface LiveSession {
  id: string
  user_id: number
  username: string
  connection_id: number
  connection_name: string
  protocol: Protocol
  host: string
  stage: string
  attached: boolean
  started_at: number
  last_activity_at: number
  source_ip: string
}

export interface AuditEvent {
  id: number
  user_id: number | null
  username: string
  event_type: string
  connection_id: number | null
  timestamp: number
  source_ip: string
  details: string
}

export interface TestResult {
  ok: boolean
  steps: { label: string; status: 'ok' | 'fail' | 'skip'; detail: string }[]
  failure?: { category: string; detail: string }
}

export interface KnownHost { id: number; host: string; port: number; key_type: string; fingerprint: string; created_at: number }

export interface Settings {
  registration_enabled: boolean
  allowed_destinations: string[]
  allowed_ports: string[]
  connect_timeout_sec: number
  idle_timeout_min: number
  max_sessions_per_user: number
  max_sessions_global: number
  session_hold_sec: number
  scan_enabled: boolean
}

export interface Discovered {
  ip: string
  port: number
  protocol: Protocol
  hostname: string
  verified: boolean
  banner: string
  latency_ms: number
}

export interface ScanJob {
  id: string
  state: 'running' | 'done' | 'cancelled'
  range: string
  protocols: Protocol[]
  addresses: number
  total: number
  done: number
  skipped: number
  found: Discovered[]
  started_at: number
  finished_at: number
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public fields: Record<string, string> = {}) {
    super(message)
  }
}

let csrfToken = ''
export const setCsrf = (t: string) => { csrfToken = t }
export const getCsrf = () => csrfToken

let onUnauthorized: (() => void) | null = null
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn }

export async function request<T = any>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken
  let res: Response
  try {
    res = await fetch(path, { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body), signal })
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e
    throw new ApiError(0, 'network', 'Cannot reach the RemoteDesk server. Check your network connection.')
  }
  let data: any = null
  const text = await res.text()
  try { data = text ? JSON.parse(text) : null } catch { /* non-JSON (proxy error page) */ }
  if (!res.ok) {
    if (res.status === 401 && onUnauthorized && !path.startsWith('/api/auth/')) onUnauthorized()
    if (!data) {
      const msg = res.status === 502 || res.status === 503 || res.status === 504
        ? 'The RemoteDesk service is unavailable. It may be restarting.'
        : `The server returned an unexpected response (HTTP ${res.status}).`
      throw new ApiError(res.status, 'http_' + res.status, msg)
    }
    throw new ApiError(res.status, data.error || 'error', data.message || 'Request failed.', data.fields || {})
  }
  return data as T
}

export const api = {
  bootstrap: () => request<{ version: string; registration_enabled: boolean; email_reset_enabled: boolean }>('GET', '/api/bootstrap'),
  me: () => request<{ user: User; csrf: string; version: string }>('GET', '/api/me'),
  login: (login: string, password: string, totp?: string) => request<{ user: User; csrf: string }>('POST', '/api/auth/login', { login, password, totp }),
  register: (email: string, username: string, password: string) => request<{ user: User; csrf: string }>('POST', '/api/auth/register', { email, username, password }),
  logout: () => request('POST', '/api/auth/logout', {}),
  forgot: (email: string) => request<{ ok: boolean; email_enabled: boolean }>('POST', '/api/auth/forgot', { email }),
  reset: (token: string, password: string) => request('POST', '/api/auth/reset', { token, password }),

  updateMe: (email: string, username: string) => request<{ user: User }>('PATCH', '/api/me', { email, username }),
  changePassword: (current: string, next: string) => request('POST', '/api/me/password', { current, new: next }),
  mfaSetup: () => request<{ secret: string; otpauth_url: string }>('POST', '/api/me/mfa/setup', {}),
  mfaEnable: (code: string) => request('POST', '/api/me/mfa/enable', { code }),
  mfaDisable: (password: string) => request('POST', '/api/me/mfa/disable', { password }),
  knownHosts: () => request<{ known_hosts: KnownHost[] }>('GET', '/api/me/known-hosts'),
  deleteKnownHost: (id: number) => request('DELETE', `/api/me/known-hosts/${id}`),

  connections: () => request<{ connections: Connection[] }>('GET', '/api/connections'),
  createConnection: (c: ConnectionInput) => request<{ connection: Connection }>('POST', '/api/connections', c),
  updateConnection: (id: number, c: ConnectionInput) => request<{ connection: Connection }>('PUT', `/api/connections/${id}`, c),
  deleteConnection: (id: number) => request('DELETE', `/api/connections/${id}`),
  webLaunch: (id: number) => request<{ url: string; ticket: string }>('POST', `/api/connections/${id}/web/launch`, {}),
  deletePreview: (id: number) => request('DELETE', `/api/connections/${id}/preview`),
  setPreviews: (enabled: boolean) => request<{ user: User }>('POST', '/api/me/previews', { enabled }),
  favorite: (id: number, favorite: boolean) => request('POST', `/api/connections/${id}/favorite`, { favorite }),
  testConnection: (id: number, draft?: ConnectionInput) => request<TestResult>('POST', '/api/connections/test', { id, draft }),
  statuses: () => request<{ statuses: Record<string, ConnStatus>; checked_at: number }>('POST', '/api/connections/status', {}),

  sessions: (limit = 50) => request<{ sessions: SessionRow[] }>('GET', `/api/sessions?limit=${limit}`),
  activeSessions: () => request<{ sessions: LiveSession[] }>('GET', '/api/sessions/active'),
  endSession: (id: string) => request('DELETE', `/api/sessions/${id}`),
  activity: (before = 0) => request<{ events: AuditEvent[] }>('GET', `/api/activity?limit=50${before ? `&before=${before}` : ''}`),
  scan: {
    suggest: () => request<{ enabled: boolean; suggestions: string[]; max_hosts: number; ports: Record<Protocol, number[]> }>('GET', '/api/scan/suggest'),
    start: (range: string, protocols: Protocol[]) => request<ScanJob>('POST', '/api/scan', { range, protocols }),
    get: (id: string) => request<ScanJob>('GET', `/api/scan/${id}`),
    cancel: (id: string) => request('DELETE', `/api/scan/${id}`),
  },
  gatewayStatus: () => request<{ ok: boolean; latency_ms: number; detail: string }>('GET', '/api/gateway/status'),

  admin: {
    users: () => request<{ users: (User & { active_sessions: number; connections: number })[] }>('GET', '/api/admin/users'),
    createUser: (u: { email: string; username: string; password: string; role: string }) => request<{ user: User }>('POST', '/api/admin/users', u),
    updateUser: (id: number, patch: Record<string, unknown>) => request<{ user: User }>('PATCH', `/api/admin/users/${id}`, patch),
    deleteUser: (id: number) => request('DELETE', `/api/admin/users/${id}`),
    resetLink: (id: number) => request<{ url: string; expires_in_hours: number }>('POST', `/api/admin/users/${id}/reset-link`, {}),
    sessions: () => request<{ active: LiveSession[]; history: SessionRow[] }>('GET', '/api/admin/sessions'),
    terminate: (id: string) => request('POST', `/api/admin/sessions/${id}/terminate`, {}),
    audit: (before = 0) => request<{ events: AuditEvent[] }>('GET', `/api/admin/audit?limit=100${before ? `&before=${before}` : ''}`),
    settings: () => request<{ settings: Settings }>('GET', '/api/admin/settings'),
    saveSettings: (s: Settings) => request<{ settings: Settings }>('PUT', '/api/admin/settings', s),
    health: () => request<any>('GET', '/api/admin/health'),
  },
}
