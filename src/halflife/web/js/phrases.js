// Tool calls and results in plain words. One vocabulary: a credential is the managed thing (orders-db), a key is
// one version of it (orders-db@v2). No DOM in this file, so it is unit-tested against real traces.

import { list } from './format.js';

/** @typedef {import('./types.js').Tone} Tone */
/** @typedef {{tone: Tone, icon: string, text: string}} Phrase */

/** Rule descriptions come from GET /v1/policy at start-up; until then (and in tests) the rule id is shown. */
/** @type {Record<string, string>} */
export const rules = {};
/** @param {string} rule */
export const ruleText = (rule) => (rules[rule] ? rules[rule].charAt(0).toLowerCase() + rules[rule].slice(1) : rule);

/** What the agent is doing while a call is in flight. @param {string} tool @param {Record<string, any>} a */
export function doing(tool, a) {
  /** @type {Record<string, string>} */
  const text = {
    read_source: `Reading ${a.source_id}`,
    list_inventory: 'Checking the inventory',
    live_sessions: `Checking who is connected with ${a.credential}`,
    access_log: `Reading who used ${a.credential} (the server's own log)`,
    propose_fix: `Writing a fix for what leaked ${a.source_id}`,
    health: `Checking ${a.consumer}`,
    service_logs: 'Reading a service log',
    prepare_rotation: `Creating a new key for ${a.credential}`,
    roll_consumer: `Moving ${a.consumer} to the new key`,
    rollback_consumer: `Moving ${a.consumer} back to the old key`,
    revoke: `Revoking the old ${a.credential} key`,
    redact_source: `Removing the key from ${a.source_id}`,
    file_incident: 'Filing the incident',
    notify_owner: 'Telling the owner',
    escalate: 'Asking on-call',
  };
  return text[tool] || tool;
}

/**
 * What happened, once the call returned.
 * @param {string} tool @param {Record<string, any>} a @param {Record<string, any>} r @param {Record<string, string[]>} [onRecord]
 * @returns {Phrase}
 */
export function done(tool, a, r, onRecord = {}) {
  if (r.blocked) {
    const left = r.services_not_on_new_key?.length ? ` (${list(r.services_not_on_new_key)} still on the old key)` : '';
    return { tone: 'warning', icon: 'block', text: `Refused by policy: ${ruleText(r.blocked)}${left}` };
  }
  if (r.error) return { tone: 'critical', icon: 'x', text: `${doing(tool, a)} failed` };
  switch (tool) {
    case 'read_source': {
      /** @type {{kind: string, key?: string}[]} */
      const f = r.scanner_findings || [];
      const live = [...new Set(f.filter((x) => x.kind === 'live_leak').map((x) => String(x.key)))];
      const decoy = f.find((x) => x.kind === 'decoy_alarm');
      if (decoy) return { tone: 'critical', icon: 'userx', text: `${r.source_id}: the decoy ${decoy.key} was used; code already disabled it` };
      const ordered = [...new Set(f.filter((x) => x.kind === 'rotation_order').map((x) => String(x.key)))];
      if (ordered.length) return { tone: 'accent', icon: 'refresh', text: `${r.source_id} orders a rotation of ${list(ordered)}; nothing leaked` };
      if (live.length) return { tone: 'critical', icon: 'alert', text: `${r.source_id} contains ${list(live)}, and it still works` };
      const what = f.some((x) => x.kind === 'dead_key') ? 'only a key that is already revoked' : f.length ? 'a secret Halflife does not manage' : 'no managed key';
      return { tone: 'neutral', icon: 'file', text: `${r.source_id} contains ${what}` };
    }
    case 'list_inventory':
      return { tone: 'neutral', icon: 'list', text: 'Inventory: ' + (r.credentials || [])
        .filter((/** @type {any} */ c) => c.consumers_on_record?.length)
        .map((/** @type {any} */ c) => `${c.credential} used by ${list(c.consumers_on_record)}`).join('; ') };
    case 'live_sessions': {
      /** @type {any[]} */
      const s = r.sessions || [];
      const ours = [...new Set(s.filter((x) => x.known_service).map((x) => String(x.client)))];
      const out = s.filter((x) => x.known_service === false);
      const rec = onRecord[r.credential] || [];
      const forgot = rec.length ? ours.filter((x) => !rec.includes(x)) : [];
      let text = `On ${r.credential} now: ${list(ours) || 'no service'}`;
      if (forgot.length) text += `. ${list(forgot)} ${forgot.length > 1 ? 'are' : 'is'} not in the inventory but ours, so it moves too`;
      if (out.length) text += `. ${list(out.map((o) => o.client + (o.claims_to_be ? ` (calls itself "${o.claims_to_be}")` : '')))} is none of ours: an intruder`;
      return { tone: out.length ? 'critical' : 'neutral', icon: 'eye', text };
    }
    case 'access_log': {
      /** @type {any[]} */
      const o = (r.clients || []).filter((/** @type {any} */ c) => c.known_service === false && (c.sessions || Object.keys(c.statements || {}).length || c.failed_logins));
      if (!o.length) return { tone: 'good', icon: 'search', text: `Access log: nobody outside our services used ${r.key || r.credential}` };
      return { tone: 'critical', icon: 'search', text: 'Access log: ' + o.map((c) =>
        `${c.client} ran ${Object.entries(c.statements || {}).map(([k, v]) => `${v}× ${k}`).join(', ') || 'nothing'}` +
        (c.refunded ? ` (refunds totalling ${c.refunded.toFixed(2)})` : '') +
        (c.failed_logins ? `, then tried the revoked key ${c.failed_logins}×` : '')).join('; ') };
    }
    case 'health':
      return { tone: r.ok ? 'neutral' : 'critical', icon: 'activity', text: `${r.service || a.consumer} is ${r.ok ? 'healthy' : 'unhealthy'}` };
    case 'service_logs':
      return { tone: 'neutral', icon: 'file', text: 'Read a service log' };
    case 'prepare_rotation':
      return { tone: 'good', icon: 'key', text: `New key ${r.new_key} created; ${r.old_key} still works, so nothing breaks` };
    case 'roll_consumer':
      return r.rolled
        ? { tone: 'good', icon: 'arrow', text: `${r.consumer} moved to ${r.now_on}, healthy for ${r.soak_seconds} s` }
        : { tone: 'critical', icon: 'undo', text: `${r.consumer ?? a.consumer} failed on the new key and was moved back` };
    case 'rollback_consumer':
      return { tone: 'warning', icon: 'undo', text: `${a.consumer} moved back to the old key` };
    case 'revoke': {
      if (!r.revoked) return { tone: 'warning', icon: 'block', text: 'Revoke refused' };
      const proof = r.proved_dead === true ? 'a login with it is refused' : r.proved_dead === null ? 'the proof could not run' : 'A LOGIN WITH IT STILL WORKS';
      const cut = r.outsider_sessions_cut?.length ? `; ${list(r.outsider_sessions_cut)} cut off` : '';
      return { tone: r.proved_dead === false ? 'critical' : 'good', icon: 'shield', text: `${r.key} revoked; ${proof}${cut}` };
    }
    case 'redact_source':
      return { tone: 'good', icon: 'erase', text: `Key removed from ${r.source_id}` + (r.github_log_deleted ? '; log deleted on GitHub' : '') };
    case 'propose_fix':
      if (r.pr) return { tone: 'good', icon: 'link', text: `Fix proposed: pull request #${r.pr} on GitHub, for review` };
      if (r.proposed) return { tone: 'good', icon: 'link', text: `Fix proposed on branch ${r.branch}, for review` };
      return { tone: 'neutral', icon: 'minus', text: `No code fix: ${r.reason}` };
    case 'file_incident':
      return { tone: r.severity === 'breach' ? 'critical' : 'good', icon: 'file', text: `${r.incident} filed` + (r.severity ? `: ${r.severity === 'none' ? 'no exposure' : r.severity}` : '') }; // older traces carry no severity
    case 'notify_owner':
      return { tone: 'good', icon: 'send', text: `Told ${r.notified}` };
    case 'escalate':
      return { tone: 'warning', icon: 'phone', text: 'Asked on-call' };
  }
  return { tone: 'neutral', icon: 'check', text: doing(tool, a) };
}
