// The typed API boundary. Every request goes through request(): it has a timeout, checks the status, parses
// defensively and throws an ApiError that errors.js turns into words. Nothing here invents an endpoint: each
// function matches a path in /openapi.json.

/** @typedef {'network'|'timeout'|'server'|'not_found'|'auth'|'conflict'|'invalid'|'too_large'|'parse'} ErrorKind */

export class ApiError extends Error {
  /** @param {ErrorKind} kind @param {number} status @param {string} detail */
  constructor(kind, status, detail) {
    super(detail || kind);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
    this.detail = detail;
  }
}

/** @type {Record<number, ErrorKind>} */
const KIND = { 401: 'auth', 403: 'auth', 404: 'not_found', 409: 'conflict', 413: 'too_large', 422: 'invalid' };
const TOKEN_KEY = 'halflife-operator-token';

/** The operator token lives in this tab only (sessionStorage), never in the URL. */
export const token = {
  get() { try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch { return ''; } },
  /** @param {string} value */
  set(value) { try { value ? sessionStorage.setItem(TOKEN_KEY, value) : sessionStorage.removeItem(TOKEN_KEY); } catch { /* private mode */ } },
};

/**
 * @param {string} path
 * @param {{method?: string, body?: unknown, signal?: AbortSignal, timeout?: number, text?: boolean}} [opts]
 * @returns {Promise<any>}
 */
export async function request(path, opts = {}) {
  const { method = 'GET', body, signal, timeout = 8000, text = false } = opts;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new ApiError('timeout', 0, 'the request took too long')), timeout);
  signal?.addEventListener('abort', () => ctrl.abort(signal.reason), { once: true });
  /** @type {Record<string, string>} */
  const headers = {};
  if (method !== 'GET') {
    headers['X-Halflife-Client'] = 'dashboard'; // a header another site's page cannot send
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token.get()) headers.Authorization = 'Bearer ' + token.get();
  }
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctrl.signal });
  } catch (err) {
    if (signal?.aborted) throw err; // the caller moved on: not an error to show
    throw err instanceof ApiError ? err : new ApiError('network', 0, String(err));
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) {
    let detail = '';
    try { detail = String((await res.json()).detail ?? ''); } catch { /* not JSON */ }
    throw new ApiError(KIND[res.status] ?? 'server', res.status, detail);
  }
  try {
    return text ? await res.text() : await res.json();
  } catch {
    throw new ApiError('parse', res.status, 'the answer was not readable');
  }
}

/** @param {string} path @param {AbortSignal} [signal] @returns {Promise<any>} */
const get = (path, signal) => request(path, { signal });
/** @param {Record<string, unknown>} q */
const query = (q) => '?' + new URLSearchParams(Object.entries(q).filter(([, v]) => v != null && v !== '').map(([k, v]) => [k, String(v)]));

/** @typedef {AbortSignal} S */

export const api = {
  /** @type {(s?: S) => Promise<import('./types.js').Session>} */
  session: (s) => get('/v1/session', s),
  /** @type {(s?: S) => Promise<import('./types.js').Overview>} */
  overview: (s) => get('/v1/overview', s),
  /** @type {(q?: {severity?: string, limit?: number, before?: string}, s?: S) => Promise<import('./types.js').IncidentSummary[]>} */
  incidents: (q = {}, s) => get('/v1/incidents' + query(q), s),
  /** @type {(id: string, s?: S) => Promise<import('./types.js').Incident>} */
  incident: (id, s) => get('/v1/incidents/' + encodeURIComponent(id), s),
  /** @type {(q?: {limit?: number, before?: number}, s?: S) => Promise<import('./types.js').Ledger>} */
  ledger: (q = {}, s) => get('/v1/ledger' + query(q), s),
  /** @type {(s?: S) => Promise<import('./types.js').Service[]>} */
  services: (s) => get('/v1/services', s),
  /** @type {(s?: S) => Promise<import('./types.js').Credential[]>} */
  credentials: (s) => get('/v1/credentials', s),
  /** @type {(s?: S) => Promise<import('./types.js').Question[]>} */
  questions: (s) => get('/v1/escalations', s),
  /** @type {(s?: S) => Promise<import('./types.js').Rule[]>} */
  policy: (s) => get('/v1/policy', s),
  /** @type {(s?: S) => Promise<import('./types.js').Audit>} */
  audit: (s) => get('/v1/audit', s),
  /** Liveness, the same answer an uptime check gets. @type {(s?: S) => Promise<{ok: boolean, killed: boolean}>} */
  health: (s) => get('/healthz', s),
  /** @type {(s?: S) => Promise<import('./types.js').Integrations>} */
  integrations: (s) => get('/v1/integrations', s),
  /** @type {(q?: {before?: number, after?: number, limit?: number}, s?: S) => Promise<import('./types.js').AuditEvent[]>} */
  events: (q = {}, s) => get('/v1/events' + query(q), s),
  /** The agent's instructions, tools, rules and modes. @type {(s?: S) => Promise<import('./types.js').AgentInfo>} */
  agentInfo: (s) => get('/v1/agent', s),
  /** @type {(s?: S) => Promise<import('./types.js').Example[]>} */
  examples: (s) => get('/v1/examples', s),
  // Raw audit records, exactly as written, so the browser can re-check the hash chain itself.
  /** @type {(name: string, s?: S) => Promise<string>} */
  exampleTrace: (name, s) => request('/v1/examples/' + encodeURIComponent(name), { signal: s, text: true }),
  /** @type {(id: string, s?: S) => Promise<string>} */
  incidentTrace: (id, s) => request('/v1/incidents/' + encodeURIComponent(id) + '/trace', { signal: s, text: true }),
  /** @type {(s?: S) => Promise<string>} */
  auditRecords: (s) => request('/v1/audit/records', { signal: s, text: true, timeout: 15000 }),

  /** @param {string} credential @param {string} note */
  answer: (credential, note) => request('/v1/escalations/' + encodeURIComponent(credential) + '/answer', { method: 'POST', body: { note } }),
  stop: () => request('/v1/stop', { method: 'POST' }),
  /** Public demo only. @returns {Promise<{injected?: string, busy?: string}>} */
  leak: () => request('/leak', { method: 'POST' }),
  /** A rotation order: a fresh key although nothing leaked. @param {string} credential @returns {Promise<{ordered: string, credential: string}>} */
  rotate: (credential) => request('/v1/credentials/' + encodeURIComponent(credential) + '/rotate', { method: 'POST' }),
  /** @param {string} source */
  testFinding: (source) => request('/v1/findings', { method: 'POST', body: { source, kind: 'tickets', text: 'Test finding sent from the Halflife dashboard. It contains no secret.' } }),
  /** One signed test event to the event webhook. @returns {Promise<{delivered: boolean, status?: number|null, detail: string}>} */
  testEvent: () => request('/v1/integrations/events/test', { method: 'POST', timeout: 12000 }),
};
