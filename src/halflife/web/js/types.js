// Shapes of everything the dashboard reads. They mirror the OpenAPI document at /openapi.json and the audit
// events in src/halflife/events.py; tests/web/store.test.js runs the reducer over real traces, so drift fails CI.

/**
 * @typedef {{public: boolean, can_stop: boolean, can_answer: boolean, can_leak: boolean, needs_token: boolean, demo_busy: boolean, demo_paused?: string|null, can_rotate?: boolean}} Session
 * @typedef {{incidents: {total: number, breach: number, exposure: number, none: number},
 *   time_to_revoke_s: {count: number, median: number|null, fastest: number|null, slowest: number|null},
 *   keys_revoked: number, policy_blocks: number, model_spend_inr: number, waiting: number, killed: boolean}} Overview
 * @typedef {'breach'|'exposure'|'none'} Severity
 * @typedef {'fixed'|'waiting'|'held'|'no_action'} IncidentStatus
 * @typedef {{id: string, status: IncidentStatus, severity: Severity, title?: string|null, credential?: string|null,
 *   leaked_key?: string|null, source?: string|null, time_to_revoke_s?: number|null, proved_dead?: boolean|null,
 *   escalated?: boolean|null, detected_at?: number|null, filed_at?: number|null, outsiders: string[]}} IncidentSummary
 * @typedef {{client: string, claims_to_be?: string|null, sessions?: number, statements?: Record<string, number>,
 *   failed_logins_after_revoke?: number, cut_by_revoke?: boolean, refunded?: number}} Outsider
 * @typedef {{at: string, ts?: number, what: string}} TimelineEntry
 * @typedef {{n: number, kind?: 'incident'|'rotation', key?: string|null, at: number|null, trigger: string, incident: string|null, source: string|null, severity: string|null,
 *   credential: string|null, seconds_to_revoke: number|null, proved_dead: boolean|null, policy_blocks: number,
 *   human_touches: number, cost_inr: number, trace: boolean}} LedgerEntry
 * @typedef {{since: number|null, incidents: number, keys_revoked_and_proven_dead: number, median_seconds_to_revoke: number|null,
 *   policy_blocks: number, human_touches: number, spend_inr: number, last_at: number|null, by_trigger: Record<string, number>,
 *   rotations?: number, rotations_proven_dead?: number, chain_ok: boolean, chain_detail: string}} LedgerSummary
 * @typedef {{summary: LedgerSummary, incidents: LedgerEntry[]}} Ledger
 * @typedef {{human_touches: number, actions: number, model_decisions: number, retries: number, fallbacks: number,
 *   rollbacks: number, escalations: number, policy_blocks: number, seconds_to_revoke: number|null, cost_inr: number}} Scorecard
 * @typedef {Omit<IncidentSummary, 'outsiders'> & {summary?: string, revoked_at?: number|null, new_key?: string|null,
 *   moved?: string[], scrubbed?: string[], outsiders: Record<string, Outsider>, timeline: TimelineEntry[],
 *   report_markdown: string, scorecard?: Scorecard|null, fix?: Fix|null, rechecks?: Recheck[]|null}} Incident
 * @typedef {{at: number, still_dead: boolean|null, services_ok: boolean, minutes_after_revoke?: number|null}} Recheck
 * @typedef {{proposed?: boolean, where?: string, branch?: string|null, commit?: string|null, files?: string[]|null,
 *   pr?: number|null, pr_url?: string|null, reason?: string|null, diff?: string}} Fix
 * @typedef {{credential: string, version: number, state: 'current'|'old'|'revoked', in_inventory: boolean}} KeyInUse
 * @typedef {{service: string, ok: boolean, keys: KeyInUse[], errors: string[]}} Service
 * @typedef {{credential: string, owner?: string|null, tier?: string|null, current_key: string,
 *   versions: {key: string, revoked: boolean}[], rotating: boolean, waiting_for_human: boolean, mode?: string,
 *   created_at?: number|null, rotate_every_days?: number|null, next_rotation_at?: number|null}} Credential
 * @typedef {{id: string, asked_at: number, credential?: string|null, update?: boolean, question: string, answered: boolean}} Question
 * @typedef {{rule: string, description: string, blocked: number}} Rule
 * @typedef {{ok: boolean, records: number, detail: string, run: string}} Audit
 * @typedef {{public: boolean, findings_auth: string, chat_alerts: boolean, github_actions?: string|null, events_webhook?: boolean}} Integrations
 *
 * @typedef {{seq: number, ts: number, run: string, type: string, data: Record<string, any>}} AuditEvent
 *
 * @typedef {'good'|'warning'|'critical'|'neutral'|'accent'} Tone
 * @typedef {{key: string, ts: number, tone: Tone, icon: string, text: string, why?: string, detail?: unknown,
 *   tags: string[], soak: boolean[], pending: boolean, kind: 'action'|'note'|'thought'}} Row
 * @typedef {{ts: number, label: string, tone: Tone}} Mark
 * @typedef {{t0: number, end: number|null, marks: Mark[]}} Window
 * @typedef {{id: string, startedAt: number, source: string|null, title: string, rows: Row[], steps: string[],
 *   moved: string[], window: Window|null, open: boolean}} Group
 * @typedef {{tone: Tone, icon: string, title: string, sub: string}} Headline
 * @typedef {{client: string, credential: string, key: string, claims_to_be?: string|null, cut: boolean}} Stranger
 *
 * @typedef {{name: string, description: string, parameters: string[], kind: 'read'|'act'|'write'}} AgentTool
 * @typedef {{model: string, fallback_model?: string|null, max_steps: number, budget_inr: number, system_prompt: string,
 *   tools: AgentTool[], rules: {rule: string, description: string}[], modes: Record<string, string>, completion_check: string}} AgentInfo
 * @typedef {{name: string, records: number, runs: number, mode?: string|null, cost_inr: number, human_touches: number,
 *   stopped: boolean, first_trigger?: string|null}} Example
 */
export {};
