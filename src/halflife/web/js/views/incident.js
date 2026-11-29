// One incident, for the security lead: what leaked, how long it stayed usable, the proof it is dead,
// who used it, and the audit records behind every line.

import { h, icon, replace, status } from '../dom.js';
import { api } from '../api.js';
import { resource } from '../resource.js';
import { parse } from '../trace.js';
import { runView } from '../components/agentview.js';
import { auditView } from '../components/auditlog.js';
import { bind, skeleton } from '../components/state.js';
import { outcome, severity } from '../components/rows.js';
import { exposureWindow } from '../components/window.js';
import { clock, list, money, plural, when } from '../format.js';

/** @type {[string, string][]} */
const TABS = [['summary', 'Summary'], ['agent', 'Inside the agent'], ['audit', 'Audit log']];

/** @param {import('../main.js').Context} ctx @param {string} param `INC-001`, or `INC-001/agent`, `INC-001/audit` */
export function incident(ctx, param) {
  const [rawId, wanted = ''] = param.split('/');
  const id = decodeURIComponent(rawId);
  const data = resource((s) => api.incident(id, s));
  const audit = resource((s) => api.audit(s));
  const box = h('div');
  /** @type {{destroy: () => void}[]} */
  const figures = [];

  const unsub = bind(box, data, {
    what: 'this incident',
    loading: () => h('div', { class: 'stack' }, skeleton(2, [40, 20]), skeleton(1, [90]), skeleton(6, [4, 22, 50])),
    render: (d) => {
      figures.splice(0).forEach((f) => f.destroy());
      const real = Boolean(d.leaked_key);
      const outs = Object.values(d.outsiders || {});
      const marks = (d.timeline || []).filter((t) => t.ts).map((t) => ({
        ts: Number(t.ts), label: t.what,
        tone: /** @type {import('../types.js').Tone} */ (t.what.startsWith('alert') ? 'critical' : t.what.startsWith('new key') ? 'accent' : t.what.includes('revoked') ? 'good' : 'neutral'),
      }));
      const win = real && d.detected_at && marks.length ? exposureWindow({ t0: d.detected_at, end: d.revoked_at ?? null, marks }) : null;
      if (win) figures.push(win);

      /** @param {string} label @param {string} value @param {'yes'|'no'|'fail'} state */
      const proof = (label, value, state) => h('li', { class: 'row ' + (state === 'yes' ? '' : state) },
        icon(state === 'yes' ? 'check' : state === 'fail' ? 'x' : 'minus'), h('span', { style: 'font-weight:500', text: label }),
        h('span', { class: state === 'yes' ? 'muted' : '', text: value }), h('span', { class: 'sr-only', text: state === 'yes' ? ' (done)' : state === 'fail' ? ' (failed)' : ' (not done)' }));

      return h('div', { class: 'stack' },
        d.summary && h('p', { class: 'lede', text: d.summary }),

        h('div', { class: 'figure' },
          h('div', null,
            h('div', { class: 'bignum' }, d.time_to_revoke_s != null ? String(d.time_to_revoke_s) : '–', d.time_to_revoke_s != null && h('small', { text: 's' })),
            h('div', { class: 'cap', text: d.time_to_revoke_s != null ? 'from the alert to the old key revoked'
              : d.escalated ? 'not revoked: a human was asked first' : real ? 'not revoked yet' : 'nothing leaked, so nothing to revoke' })),
          win ? win.node : h('div', { class: 'muted', text: real ? 'No timing was recorded for this incident.' : 'No live key was exposed, so there is no exposure window.' })),

        d.scorecard && scoreSection(d.scorecard),

        d.fix && fixSection(d.fix),

        h('div', { class: 'split' },
          h('section', { class: 'section proof', 'aria-labelledby': 'h-proof' },
            h('header', null, h('h2', { id: 'h-proof', text: 'Remediation proof' }), h('span', { class: 'aside', text: 'from the audit log, when the incident was filed' })),
            h('ul', { class: 'rows' },
              proof('Leak confirmed', real ? `${d.leaked_key} matched the real key in ${d.source}` : `No live managed key in ${d.source || 'the item'}`, real ? 'yes' : 'no'),
              proof('New key issued', d.new_key || (real ? 'Not yet' : 'Not needed'), d.new_key ? 'yes' : 'no'),
              proof('Services moved', d.moved?.length ? `${list(d.moved)}, each health-checked` : real ? 'None yet' : 'Not needed', d.moved?.length ? 'yes' : 'no'),
              proof('Old key revoked', d.revoked_at ? `At ${clock(d.revoked_at)}` : d.escalated ? 'Held: waiting for a human' : real ? 'Not yet' : 'Not needed', d.revoked_at ? 'yes' : 'no'),
              proof('Proven dead', d.proved_dead === true ? 'A login with the old key was tried and refused' : d.proved_dead === false ? 'A login with the old key STILL WORKS' : 'Not checked',
                d.proved_dead === true ? 'yes' : d.proved_dead === false ? 'fail' : 'no'),
              ...(d.rechecks || []).map((r) => {
                const fine = r.still_dead === true && r.services_ok;
                return proof(fine ? 'Still dead' : 'Re-check failed', `Re-checked at ${clock(r.at)}, ${r.minutes_after_revoke ?? '–'} min after the revoke: `
                  + (fine ? 'still refused, and every service is healthy on the new key'
                    : r.still_dead === false ? 'a login with the old key WORKS AGAIN. On-call was paged'
                      : r.still_dead == null ? 'the old key could not be tried. On-call was paged'
                        : 'a service is not healthy on the new key. On-call was paged'), fine ? 'yes' : 'fail');
              }),
              proof('Leak scrubbed', d.scrubbed?.length ? list(d.scrubbed) : 'Not at filing time', d.scrubbed?.length ? 'yes' : 'no'))),

          h('section', { class: 'section', 'aria-labelledby': 'h-used' },
            h('header', null, h('h2', { id: 'h-used', text: 'Who used the key' })),
            outs.length
              ? h('div', null, ...outs.map((o) => {
                const queries = Object.values(o.statements || {}).reduce((a, b) => a + b, 0);
                return h('div', null,
                  h('div', { class: 'row', style: 'grid-template-columns:auto minmax(0,1fr)' }, status('critical', 'userx', o.client),
                    h('span', { class: 'muted truncate', text: [o.claims_to_be && `called itself "${o.claims_to_be}"`, o.cut_by_revoke && 'cut off by the revoke'].filter(Boolean).join(' · ') })),
                  h('div', { class: 'facts' },
                    h('div', null, h('b', { class: 'num', text: String(o.sessions || 0) }), h('span', { text: o.sessions === 1 ? 'session' : 'sessions' })),
                    h('div', null, h('b', { class: 'num', text: String(queries) }), h('span', { text: queries === 1 ? 'action run' : 'actions run' })),
                    o.refunded != null && h('div', null, h('b', { class: 'num', text: o.refunded.toFixed(2) }), h('span', { text: 'refunded to them' })),
                    h('div', null, h('b', { class: 'num', text: String(o.failed_logins_after_revoke || 0) }), h('span', { text: 'tries after the revoke' }))),
                  Object.keys(o.statements || {}).length > 0 && h('div', { class: 'row mono muted', style: 'grid-template-columns:minmax(0,1fr)' },
                    h('span', { class: 'truncate', text: Object.entries(o.statements || {}).map(([k, n]) => `${n}× ${k}`).join(' · ') })));
              }))
              : h('div', { class: 'row muted', style: 'grid-template-columns:minmax(0,1fr)', text: real ? 'Only our own services. No outside address used this key.' : 'Nothing leaked, so there was nothing to use.' }))),

        h('section', { class: 'section timeline', 'aria-labelledby': 'h-timeline' },
          h('header', null, h('h2', { id: 'h-timeline', text: 'Timeline' }), h('span', { class: 'aside', text: plural((d.timeline || []).length, 'step') })),
          h('ul', { class: 'rows' }, ...(d.timeline || []).map((t) => h('li', { class: 'row' },
            h('span', { class: 'mono faint', text: t.ts ? clock(t.ts) : t.at }), h('span', { text: t.what }))))),

        auditSection(d.id));
    },
  });

  /** What stops it happening again: the fix Halflife proposed, never merged. @param {import('../types.js').Fix} fx */
  function fixSection(fx) {
    const where = fx.pr_url
      ? h('a', { href: fx.pr_url, target: '_blank', rel: 'noopener' }, icon('ext'), `Pull request #${fx.pr} on GitHub`)
      : fx.proposed ? h('span', { class: 'mono', text: fx.branch || '' }) : null;
    const lines = (fx.diff || '').split('\n').filter((l) => l && !l.startsWith('diff --git') && !l.startsWith('index '));
    return h('section', { class: 'section', 'aria-labelledby': 'h-fix' },
      h('header', null, h('h2', { id: 'h-fix', text: 'Stops it happening again' }),
        h('span', { class: 'aside', text: fx.proposed ? 'written by code from the cause, for a human to review and merge' : '' })),
      fx.proposed
        ? h('div', null,
          h('div', { class: 'row', style: 'grid-template-columns:auto minmax(0,1fr)' }, status('good', 'check', 'Fix proposed'),
            h('span', { class: 'muted truncate' }, where, ' · ', (fx.files || []).join(', '), ' · not merged')),
          lines.length > 0 && h('pre', { class: 'diff', tabIndex: 0, 'aria-label': 'The change, as a review copy (secret values redacted)' },
            ...lines.map((l) => h('span', { class: l.startsWith('+') && !l.startsWith('+++') ? 'add' : l.startsWith('-') && !l.startsWith('---') ? 'del' : l.startsWith('@@') ? 'hunk' : '', text: l + '\n' }))))
        : h('div', { class: 'row muted', style: 'grid-template-columns:minmax(0,1fr)', text: `No code fix: ${fx.reason || 'nothing in code caused it'}` }));
  }

  /** How the run went, counted from the audit log. @param {import('../types.js').Scorecard} sc */
  function scoreSection(sc) {
    /** @type {[number, string, string][]} */
    const counts = [[sc.human_touches, 'human touch', 'human touches'], [sc.actions, 'action', 'actions'],
      [sc.model_decisions, 'model decision', 'model decisions'], [sc.retries, 'retry', 'retries'],
      [sc.fallbacks, 'model fallback', 'model fallbacks'], [sc.rollbacks, 'rollback', 'rollbacks'],
      [sc.escalations, 'escalation', 'escalations'], [sc.policy_blocks, 'policy block', 'policy blocks']];
    return h('section', { class: 'section', 'aria-labelledby': 'h-score' },
      h('header', null, h('h2', { id: 'h-score', text: 'Run without a human' }),
        h('span', { class: 'aside', text: 'counted from the audit log, never reported by the model' })),
      h('div', { class: 'facts wrap' }, ...counts.map(([n, one, many]) => h('div', null, h('b', { class: 'num', text: String(n) }), h('span', { text: n === 1 ? one : many }))),
        h('div', null, h('b', { class: 'num', text: money(sc.cost_inr) }), h('span', { text: 'model cost' }))));
  }

  /** @param {string} incidentId */
  function auditSection(incidentId) {
    const line = h('div');
    figures.push({ destroy: bind(line, audit, {
      what: 'the audit check',
      loading: () => skeleton(1, [50]),
      render: (a) => h('div', { class: 'row', style: 'grid-template-columns:auto minmax(0,1fr) auto' },
        a.ok ? status('good', 'check', 'Chain intact') : status('critical', 'x', 'Chain broken'),
        h('span', { class: 'muted truncate', text: `${plural(a.records, 'record')} in this run, each hashing the one before it. ${a.detail}.` }),
        h('span', { class: 'form-actions' },
          h('a', { class: 'btn', href: `/v1/incidents/${incidentId}/report.md`, download: `${incidentId}.md` }, icon('file'), 'Download report'),
          h('a', { class: 'btn', href: `/v1/incidents/${incidentId}/trace`, download: `${incidentId}.jsonl` }, icon('download'), 'Download records'))),
    }) });
    return h('section', { class: 'section', 'aria-labelledby': 'h-audit' },
      h('header', null, h('h2', { id: 'h-audit', text: 'Audit trail' }), h('span', { class: 'aside', text: 'the records this page was built from' })), line);
  }

  // the incident's title stays above the tabs, so every view of it says which incident it is
  const head = h('div');
  const unsubHead = data.subscribe((s) => {
    if (s.status === 'loading') return replace(head, skeleton(2, [40, 24]));
    const d = s.data;
    if (!d) return replace(head); // the summary below says what went wrong, once
    replace(head, h('div', { class: 'title' },
      h('h2', { text: d.title || d.id }),
      h('div', { class: 'meta' }, severity(d.severity), outcome(d), d.source && h('span', null, 'from ', h('span', { class: 'mono', text: d.source })), when(d.filed_at ?? d.detected_at))));
  });

  // Inside the agent and the Audit log read the same records: the run that handled this incident
  /** @type {ReturnType<typeof resource<string>>|null} */
  let trace = null;
  /** @type {{destroy: () => void}[]} */
  const views = [];
  /** @type {Record<string, HTMLElement>} */
  const panels = {};
  const built = new Set(['summary']);
  const tabs = TABS.map(([k, label]) => h('button', { type: 'button', role: 'tab', id: `tab-${k}`, 'aria-controls': `panel-${k}`, class: 'tab' }, label));
  for (const [k] of TABS) panels[k] = h('div', { role: 'tabpanel', id: `panel-${k}`, 'aria-labelledby': `tab-${k}`, tabIndex: 0, class: 'tabpanel' });
  panels.summary.append(box);

  /** @param {string} k */
  function build(k) {
    if (built.has(k)) return;
    built.add(k);
    if (k === 'agent') {
      trace ??= resource((s) => api.incidentTrace(id, s));
      const holder = h('div');
      /** @type {ReturnType<typeof runView>|null} */
      let run = null;
      views.push({ destroy: bind(holder, trace, {
        what: "this incident's records",
        loading: () => h('div', { class: 'stack' }, skeleton(2, [60, 30]), skeleton(6, [8, 70])),
        render: (text) => { run?.destroy(); const events = parse(text); run = runView({ events: () => events }); return run.node; },
      }) }, { destroy: () => run?.destroy() });
      panels.agent.append(holder);
    } else if (k === 'audit') {
      const view = auditView({ load: (s) => api.incidentTrace(id, s), download: { href: `/v1/incidents/${encodeURIComponent(id)}/trace`, name: `${id}.jsonl` } });
      views.push(view);
      panels.audit.append(view.node);
    }
  }

  /** @param {string} k @param {boolean} [focus] */
  function select(k, focus = false) {
    build(k);
    tabs.forEach((t, i) => {
      const on = TABS[i][0] === k;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      if (on && focus) t.focus();
    });
    for (const [key, p] of Object.entries(panels)) p.hidden = key !== k;
    history.replaceState(null, '', `#/incidents/${encodeURIComponent(id)}${k === 'summary' ? '' : '/' + k}`); // the address names the tab; no new history entry
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(TABS[i][0]));
    t.addEventListener('keydown', (e) => {
      const next = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? TABS.length - 1 : null;
      if (next === null) return;
      e.preventDefault();
      select(TABS[(next + TABS.length) % TABS.length][0], true);
    });
  });
  select(TABS.some(([k]) => k === wanted) ? wanted : 'summary');

  return {
    node: h('div', { class: 'stack' }, head,
      h('div', null, h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Views of this incident' }, ...tabs), ...Object.values(panels))),
    title: id,
    parent: { title: 'Incidents', href: '#/incidents' },
    destroy() { unsub(); unsubHead(); data.stop(); audit.stop(); trace?.stop(); figures.forEach((f) => f.destroy()); views.forEach((v) => v.destroy()); },
  };
}
