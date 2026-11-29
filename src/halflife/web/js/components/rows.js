// Rows shared by several screens: an incident in a list, and who holds which key.

import { h, icon, status } from '../dom.js';
import { ago, money, plural, secs, when } from '../format.js';

/** @typedef {import('../types.js').IncidentSummary} IncidentSummary */

const stamp = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** One line: everything the watcher did since it was launched, from the ledger. @param {import('../types.js').LedgerSummary} s */
export function sinceLine(s) {
  /** @param {number} n @param {string} one @param {string} [many] */
  const fig = (n, one, many) => h('span', null, h('b', { text: plural(n, one, many).split(' ')[0] }), ' ' + plural(n, one, many).split(' ').slice(1).join(' '));
  return h('p', { class: 'since' }, icon('clock'),
    h('span', null, 'Running unattended since ', h('b', { text: s.since ? stamp.format(s.since * 1000) : '–' })),
    fig(s.incidents, 'incident'), fig(s.keys_revoked_and_proven_dead, 'key revoked and proven dead', 'keys revoked and proven dead'),
    s.rotations ? fig(s.rotations, 'planned rotation') : null,
    s.median_seconds_to_revoke != null && h('span', null, 'median ', h('b', { text: secs(Math.round(s.median_seconds_to_revoke)) }), ' to revoke'),
    fig(s.policy_blocks, 'policy block'), fig(s.human_touches, 'human touch', 'human touches'),
    h('span', null, h('b', { text: money(s.spend_inr) }), ' spent'),
    s.last_at != null && h('span', null, 'last incident ', h('b', { text: ago(s.last_at) })),
    !s.chain_ok && status('critical', 'x', 'ledger chain broken'));
}

/** The status line that opens Overview and Activity. @param {import('../types.js').Headline} hl */
export function headlineNode(hl) {
  return h('div', { class: 'headline ' + hl.tone }, h('span', { class: 'mark' }, icon(hl.icon)),
    h('div', null, h('h2', { text: hl.title }), h('p', { text: hl.sub.length > 200 ? hl.sub.slice(0, 200) + '…' : hl.sub })));
}

/** @param {string} sev */
export function severity(sev) {
  if (sev === 'breach') return status('critical', 'alert', 'Breach');
  if (sev === 'exposure') return status('warning', 'eye', 'Exposure');
  return status('neutral', 'minus', 'No exposure');
}

/** What became of the leaked key, in one phrase. @param {Pick<IncidentSummary, 'status'|'time_to_revoke_s'|'proved_dead'>} i */
export function outcome(i) {
  if (i.status === 'fixed') return status(i.proved_dead === false ? 'critical' : 'good', 'check', `${secs(i.time_to_revoke_s)} · ${i.proved_dead ? 'proven dead' : i.proved_dead === false ? 'STILL VALID' : 'revoked'}`);
  if (i.status === 'waiting') return status('warning', 'phone', 'Waiting for a human');
  if (i.status === 'held') return status('warning', 'clock', 'Not revoked');
  return status('neutral', 'minus', 'Nothing to rotate');
}

/** @param {IncidentSummary} i */
export function incidentRow(i) {
  return h('li', null, h('a', { class: 'row incident', href: '#/incidents/' + i.id },
    severity(i.severity),
    h('span', { class: 'mono faint hide-sm', text: i.id }),
    h('span', { class: 'truncate', title: i.title || '', text: i.title || i.credential || 'Untitled' }),
    h('span', { class: 'mono muted truncate hide-sm', text: i.leaked_key || '' }),
    h('span', { class: 'hide-sm' }, outcome(i)),
    when(i.filed_at ?? i.detected_at)));
}

/**
 * Who holds which key: one row per service, one column per credential, asked live from each service.
 * @param {import('../types.js').Service[]} services
 * @param {import('../types.js').Stranger[]} strangers clients from addresses that are none of ours
 */
export function keymap(services, strangers) {
  const credentials = [...new Set([...services.flatMap((s) => s.keys.map((k) => k.credential)), ...strangers.map((s) => s.credential)])].sort();
  const head = h('tr', null, h('th', { scope: 'col', text: 'Service' }), ...credentials.map((c) => h('th', { scope: 'col', class: 'mono', text: c })));
  const body = services.map((s) => {
    const unknown = s.keys.filter((k) => !k.in_inventory).map((k) => k.credential);
    return h('tr', null,
      h('th', { scope: 'row', style: 'font-weight:500;color:var(--text)' },
        h('span', { class: 'status ' + (s.ok ? 'good' : 'critical') }, h('span', { class: 'dot' + (s.ok ? '' : ' critical'), 'aria-hidden': 'true' }), s.service),
        !s.ok && h('span', { class: 'note', text: s.errors[0] || 'unhealthy' }),
        unknown.length > 0 && h('span', { class: 'note', title: 'It uses ' + unknown.join(', ') + ' but the inventory does not list it', text: 'not in the inventory' })),
      ...credentials.map((c) => {
        const k = s.keys.find((x) => x.credential === c);
        if (!k) return h('td', { class: 'faint', text: '–' });
        const label = k.state === 'current' ? 'current key' : k.state === 'old' ? 'old key, still valid' : 'revoked key';
        return h('td', null, h('span', { class: 'kv ' + k.state, title: label }, icon(k.state === 'current' ? 'check' : k.state === 'old' ? 'clock' : 'x'),
          'v' + k.version, h('span', { class: 'sr-only', text: ' ' + label })));
      }));
  });
  const intruders = strangers.map((o) => h('tr', { class: 'intruder' },
    h('th', { scope: 'row', style: 'font-weight:500' }, status('critical', 'userx', o.client),
      h('span', { class: 'note', text: (o.claims_to_be ? `calls itself "${o.claims_to_be}" · ` : '') + (o.cut ? 'cut off' : 'intruder') })),
    ...credentials.map((c) => h('td', null, c === o.credential && h('span', { class: 'kv revoked', style: o.cut ? '' : 'text-decoration:none;color:var(--text)' }, icon(o.cut ? 'x' : 'alert'), String(o.key).split('@')[1] || o.key)))));
  // a wide table scrolls inside its own region, reachable by keyboard, never the whole page
  return h('div', { class: 'tablewrap', tabIndex: 0, role: 'region', 'aria-label': 'Who holds which key' },
    h('table', { class: 'grid' }, h('thead', null, head), h('tbody', null, ...body, ...intruders)));
}
