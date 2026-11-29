// Inside the agent: one run, step by step. What the model was told, what it thought, what it decided, what the
// guardrails in code said, and what happened, with a timeline and a replay of the state at any moment.
// Everything comes from the hash-chained audit records; nothing here is reported by the model about itself.

import { h, icon, replace, status } from '../dom.js';
import { api } from '../api.js';
import { money } from '../format.js';
import { ruleText } from '../phrases.js';
import { resource } from '../resource.js';
import { initial, reduce, STEPS } from '../store.js';
import { modeText, runs, runTitle, stats, steps as stepsOf, timeline } from '../trace.js';
import { fields } from './fields.js';
import { headlineNode } from './rows.js';
import { bind, empty, skeleton } from './state.js';
import { waterfall } from './waterfall.js';
import { exposureWindow } from './window.js';

/** @typedef {import('../types.js').AuditEvent} AuditEvent */
/** @typedef {import('../trace.js').Step} Step */
/** @typedef {import('../trace.js').Call} Call */

const LONG = new Set(['title', 'summary', 'message', 'question', 'text', 'note']);
const SPEEDS = [1, 4, 16];
const reduced = () => globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

/** Text with key labels such as ⟦orders-db@v1⟧ shown as key chips. @param {string} text */
function withKeys(text) {
  return text.split(/(⟦[^⟧]+⟧)/).filter(Boolean).map((part) => part.startsWith('⟦')
    ? h('span', { class: 'kchip', title: 'A key: Halflife and the model only ever see its label, never its value' }, icon('key'), part.slice(1, -1))
    : part);
}

/** @param {{verdict: string, rule: string}|null} v @param {Call} c */
function verdictNode(v, c) {
  if (c.byCode) return status('neutral', 'shield', "Called by Halflife's code, not the model");
  if (c.unmatched) return status('warning', 'x', 'Never reached the guardrails');
  if (!v) return status('good', 'check', 'Allowed by the rules in code');
  if (v.verdict === 'block') return status('warning', 'block', `Refused: ${ruleText(v.rule)}`);
  if (v.verdict === 'escalate') return status('warning', 'phone', `Handed to a human: ${ruleText(v.rule)}`);
  return status('accent', 'erase', `Cleaned before sending: ${ruleText(v.rule)}`);
}

/** @param {Call} c */
function callNode(c) {
  const args = Object.entries(c.args).filter(([k]) => k !== 'reason');
  const short = args.filter(([k, v]) => !LONG.has(k) && String(v).length <= 48);
  const long = args.filter(([k, v]) => LONG.has(k) || String(v).length > 48);
  const shown = c.endType !== 'blocked' && c.endType !== 'escalated'; // a refusal's result is the refusal itself
  return h('li', { class: 'call' },
    h('div', { class: 'callrow' }, h('span', { class: 'tool mono', text: c.tool }),
      ...short.map(([k, v]) => h('span', { class: 'arg' }, h('span', { class: 'faint', text: k.replaceAll('_', ' ') + ' ' }), ...withKeys(String(v))))),
    ...long.map(([k, v]) => h('p', { class: 'argtext' }, h('span', { class: 'faint', text: k.replaceAll('_', ' ') + ': ' }), ...withKeys(String(v)))),
    c.reason && h('p', { class: 'why' }, h('span', { class: 'faint', text: 'Why: ' }), c.reason),
    h('div', { class: 'outcome' }, verdictNode(c.verdict, c),
      shown && h('span', { class: `status ${c.phrase.tone}` }, icon(c.phrase.icon), ...withKeys(c.phrase.text)),
      c.soaks.length > 0 && h('span', { class: 'soak', role: 'img', 'aria-label': `${c.soaks.filter(Boolean).length} of ${c.soaks.length} health checks passed` },
        ...c.soaks.map((ok) => h('i', { class: ok ? '' : 'bad' }))),
      c.ms !== null && h('span', { class: 'faint num', text: c.ms < 1000 ? `${c.ms} ms` : `${(c.ms / 1000).toFixed(1)} s` })),
    c.result && h('details', { class: 'reveal' }, h('summary', null, 'What came back'), fields(c.result)));
}

/** @param {Step} s @param {number} t0 */
function stepNode(s, t0) {
  const took = Math.max(0, s.t1 - s.t0);
  const tokens = s.tokens ? s.tokens.prompt + s.tokens.completion : null;
  return h('li', { class: 'stepcard' + (s.final ? ' final' : ''), id: `step-${s.key.replace(/[^A-Za-z0-9_-]/g, '_')}`, tabIndex: -1 },
    h('header', { class: 'stephead' },
      h('span', { class: 'stepno', text: s.final ? 'Last decision' : `Decision ${s.n}` }),
      h('span', { class: 'faint num', text: `+${(s.t1 - t0).toFixed(1)} s` }),
      h('span', { class: 'faint num', text: [`thought for ${took.toFixed(1)} s`, tokens !== null && `${tokens.toLocaleString()} tokens`,
        s.cost !== null && s.cost > 0 && money(s.cost)].filter(Boolean).join(' · ') })),
    ...s.notes.map((n) => h('p', { class: 'note warn' }, icon('alert'), n)),
    s.told && h('div', { class: 'phase' }, h('span', { class: 'plabel', text: s.n === 1 ? 'It was told' : 'It had just learned' }),
      h('p', { class: 'told' }, ...withKeys(s.told))),
    h('div', { class: 'phase' }, h('span', { class: 'plabel', text: s.reasoning ? 'It thought' : 'It said' }),
      s.reasoning || s.content ? h('p', { class: 'thought' }, ...withKeys(s.reasoning || s.content))
        : h('p', { class: 'faint', text: 'No words: it went straight to the calls below.' }),
      s.reasoning && s.content && h('p', { class: 'said' }, h('span', { class: 'faint', text: 'It said: ' }), ...withKeys(s.content))),
    s.calls.length > 0 && h('div', { class: 'phase' }, h('span', { class: 'plabel', text: s.calls.length === 1 ? 'It decided' : `It decided on ${s.calls.length} calls` }),
      h('ul', { class: 'calls' }, ...s.calls.map(callNode))));
}

/** The state of the world at a moment of the run, rebuilt from the records up to it. @param {AuditEvent[]} upto */
function moment(upto) {
  const m = initial();
  for (const e of upto) reduce(m, e);
  const g = m.groups[m.groups.length - 1];
  const win = g?.window ? exposureWindow(g.window, { until: upto[upto.length - 1]?.ts }) : null;
  const strangers = Object.values(m.strangers);
  const node = h('div', { class: 'moment' },
    headlineNode(m.headline),
    g?.window && h('div', { class: 'steps flat', role: 'list', 'aria-label': 'Steps of the job' }, ...STEPS.map(([id, label]) => h('span', { role: 'listitem', class: g.steps.includes(id) ? 'done' : '' },
      icon(g.steps.includes(id) ? 'check' : 'minus'), label, h('span', { class: 'sr-only', text: g.steps.includes(id) ? ' (done)' : ' (not yet)' })))),
    win ? win.node : null,
    strangers.length > 0 && h('ul', { class: 'rows' }, ...strangers.map((o) => h('li', { class: 'row', style: 'grid-template-columns:auto minmax(0,1fr)' },
      status('critical', 'userx', o.client),
      h('span', { class: 'muted', text: [o.claims_to_be && `calls itself "${o.claims_to_be}"`, `on ${o.key}`, o.cut ? 'cut off by the revoke' : 'still connected'].filter(Boolean).join(' · ') })))));
  return { node, destroy: () => win?.destroy() };
}

/** The agent's instructions, tools and rules, from the server. @param {ReturnType<typeof resource<import('../types.js').AgentInfo>>} info */
function instructions(info) {
  const box = h('div');
  const unsub = bind(box, info, {
    what: "the agent's instructions",
    loading: () => skeleton(3, [30, 50]),
    render: (a) => h('div', { class: 'instr' },
      h('p', { class: 'muted' }, `Model ${a.model}`, a.fallback_model ? `, with ${a.fallback_model} as the backup` : '',
        `. At most ${a.max_steps} decisions and ₹${a.budget_inr} per run. The model sees these instructions, the alert, and the results of its own calls. Nothing else.`),
      h('details', { class: 'reveal' }, h('summary', null, 'Its instructions, word for word'), h('pre', { class: 'prompt', tabIndex: 0, text: a.system_prompt })),
      h('details', { class: 'reveal' }, h('summary', null, `Its ${a.tools.length} tools`),
        h('ul', { class: 'rows' }, ...a.tools.map((t) => h('li', { class: 'row toolrow' },
          h('span', { class: 'mono', text: t.name }),
          h('span', { class: `kind k-${t.kind}` }, icon(t.kind === 'read' ? 'eye' : t.kind === 'act' ? 'send' : 'key'), t.kind === 'read' ? 'Reads' : t.kind === 'act' ? 'Reports' : 'Changes systems'),
          h('span', { class: 'muted' }, t.description, t.parameters.length > 0 && h('span', { class: 'faint', text: ` (${t.parameters.join(', ')})` })))))),
      h('details', { class: 'reveal' }, h('summary', null, `${a.rules.length} rules enforced in code on every call, whatever the model decides`),
        h('ul', { class: 'rows' }, ...a.rules.map((r) => h('li', { class: 'row rulerow' }, h('span', { class: 'mono truncate', title: r.rule, text: r.rule }), h('span', { class: 'muted', text: r.description }))))),
      h('p', { class: 'muted' }, h('b', { text: 'How much it does alone: ' }), Object.entries(a.modes).map(([tier, mode]) => `${tier} tier ${mode}`).join(', ') + '. ',
        h('b', { text: 'When it says it is done: ' }), a.completion_check)),
  });
  return { node: box, destroy: unsub };
}

/**
 * The whole view for one log: pick a run, read its numbers, watch it on the timeline, replay it, read every step.
 * @param {{events: () => AuditEvent[], subscribe?: (fn: () => void) => () => void, live?: boolean}} source
 * @returns {{node: HTMLElement, destroy: () => void}}
 */
export function runView(source) {
  const info = resource((s) => api.agentInfo(s));
  const root = h('div', { class: 'agentview stack' });
  const pick = h('div', { class: 'runpick' });
  const facts = h('div');
  const bar = h('div', { class: 'replaybar', role: 'group', 'aria-label': 'Replay' });
  const fallBox = h('div');
  const nowBox = h('div');
  const list = h('ol', { class: 'stepcards' });
  const tail = h('div');
  const instr = instructions(info);
  /** @type {AuditEvent[][]} */
  let all = [];
  let chosen = source.live ? -1 : 0; // -1: the newest run, followed as it grows; a finished log opens on its first
  let pos = -1; // index of the record shown; -1: the newest
  let speed = 1;
  /** @type {ReturnType<typeof setTimeout>|undefined} */
  let timer;
  /** @type {ReturnType<typeof waterfall>|null} */
  let fall = null;
  /** @type {ReturnType<typeof moment>|null} */
  let now = null;
  /** @type {Map<string, {sig: string, node: HTMLElement}>} */
  const cards = new Map();
  let drawnRun = '';

  const play = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false' }, icon('zap'), 'Play');
  const scrub = /** @type {HTMLInputElement} */ (h('input', { type: 'range', min: '0', max: '0', value: '0', 'aria-label': 'Replay position' }));
  const where = h('span', { class: 'faint num', role: 'status' });
  const speeds = h('div', { class: 'seg', role: 'group', 'aria-label': 'Replay speed' }, ...SPEEDS.map((k) => h('button', { type: 'button', 'aria-pressed': String(k === speed),
    onclick: (/** @type {Event} */ e) => { speed = k; for (const b of speeds.children) b.setAttribute('aria-pressed', String(b === e.currentTarget)); } }, `${k}×`)));
  const end = h('button', { class: 'btn quiet', type: 'button', onclick: () => { stop(); setPos(-1); } }, source.live ? 'Follow live' : 'Show the end');
  play.addEventListener('click', () => (timer ? stop() : start()));
  scrub.addEventListener('input', () => { stop(); setPos(Number(scrub.value)); });
  replace(bar, play, scrub, where, speeds, end);

  const run = () => all[chosen === -1 ? all.length - 1 : chosen] || [];

  function start() {
    const r = run();
    if (!r.length) return;
    if (pos === -1 || pos >= r.length - 1) setPos(0);
    play.setAttribute('aria-pressed', 'true');
    replace(play, icon('pause'), 'Pause');
    const tick = () => {
      const cur = pos === -1 ? r.length - 1 : pos;
      if (cur >= r.length - 1) return stop();
      setPos(cur + 1);
      const gap = (r[cur + 1].ts - r[cur].ts) * 1000 / speed;
      timer = setTimeout(tick, Math.min(1200, Math.max(reduced() ? 120 : 40, gap)));
    };
    timer = setTimeout(tick, 300);
  }
  function stop() {
    clearTimeout(timer);
    timer = undefined;
    play.setAttribute('aria-pressed', 'false');
    replace(play, icon('zap'), 'Play');
  }

  /** @param {number} p -1 for the newest record */
  function setPos(p) {
    const r = run();
    pos = p >= r.length - 1 ? -1 : p;
    const at = pos === -1 ? r.length - 1 : pos;
    scrub.max = String(Math.max(0, r.length - 1));
    scrub.value = String(at);
    where.textContent = r.length ? `Record ${at + 1} of ${r.length} · +${(r[at].ts - r[0].ts).toFixed(1)} s` : '';
    now?.destroy();
    now = moment(r.slice(0, at + 1));
    replace(nowBox, h('section', { class: 'section', 'aria-labelledby': 'h-moment' },
      h('header', null, h('h2', { id: 'h-moment', text: pos === -1 ? (source.live ? 'Now' : 'At the end') : 'At this moment' }),
        h('span', { class: 'aside', text: 'rebuilt from the records up to this point' })), now.node));
    fall?.setPlayhead(pos === -1 ? null : r[at].ts);
    const current = r.slice(0, at + 1).filter((e) => e.type === 'llm.response').pop();
    for (const [key, c] of cards) {
      const on = pos !== -1 && current !== undefined && key === `${current.run}:${current.seq}`;
      c.node.classList.toggle('current', on);
      on ? c.node.setAttribute('aria-current', 'step') : c.node.removeAttribute('aria-current');
    }
  }

  /** @param {number} step */
  function jump(step) {
    const target = list.children[step];
    if (target instanceof HTMLElement) { target.scrollIntoView({ behavior: reduced() ? 'auto' : 'smooth', block: 'start' }); target.focus({ preventScroll: true }); }
  }

  function draw() {
    all = runs(source.events());
    if (!all.length) {
      replace(root, empty('activity', 'No agent run yet', source.live ? 'When a leak arrives, every decision the agent makes shows up here as it happens.' : 'These records hold no agent run.'));
      return;
    }
    const r = run();
    const key = `${r[0].run}:${r[0].seq}`;
    const fresh = key !== drawnRun;
    if (fresh) { cards.clear(); replace(list); drawnRun = key; pos = -1; stop(); }

    replace(pick, ...(all.length > 1 ? [h('div', { class: 'seg runseg', role: 'group', 'aria-label': 'Which run' }, ...all.map((x, i) => h('button', { type: 'button',
      'aria-pressed': String((chosen === -1 ? all.length - 1 : chosen) === i), title: runTitle(x),
      onclick: () => { chosen = source.live && i === all.length - 1 ? -1 : i; draw(); } }, `${i + 1} · ${runTitle(x)}`)))] : []));

    const st = stats(r);
    replace(facts, h('div', { class: 'facts wrap agentfacts' },
      ...[[st.steps, 'model decision', 'model decisions'], [st.actions, 'tool call', 'tool calls'], [st.refusals, 'refused by policy', 'refused by policy'],
        [st.retries, 'retry', 'retries'], [st.fallbacks, 'model fallback', 'model fallbacks'], [st.humans, 'human touch', 'human touches']]
        .map(([n, one, many]) => h('div', null, h('b', { class: 'num', text: String(n) }), h('span', { text: n === 1 ? String(one) : String(many) }))),
      h('div', null, h('b', { class: 'num', text: `${st.seconds} s` }), h('span', { text: 'start to end' })),
      h('div', null, h('b', { class: 'num', text: money(st.cost) }), h('span', { text: 'model cost' })),
      st.tokens && h('div', null, h('b', { class: 'num', text: (st.tokens.prompt + st.tokens.completion).toLocaleString() }), h('span', { text: 'tokens' })),
      h('div', null, h('b', { class: 'mono model', text: st.model || '–' }), h('span', { text: modeText(st.mode) }))));

    fall?.destroy();
    fall = waterfall(timeline(r), { onSelect: jump });
    replace(fallBox, h('section', { class: 'section', 'aria-labelledby': 'h-fall' },
      h('header', null, h('h2', { id: 'h-fall', text: 'Timeline' }), h('span', { class: 'aside', text: 'every model decision and tool call, to scale; click one to read it' })), fall.node));

    const { steps: list_, finish, after } = stepsOf(r);
    const nodes = list_.map((s) => {
      const sig = `${s.calls.length}|${s.calls.map((c) => c.endType + c.soaks.length).join()}|${s.content.length}`;
      let kept = cards.get(s.key);
      if (!kept || kept.sig !== sig) {
        const node = stepNode(s, r[0].ts);
        if (kept) kept.node.replaceWith(node);
        kept = { sig, node };
        cards.set(s.key, kept);
      }
      return kept.node;
    });
    nodes.forEach((n, i) => { if (list.children[i] !== n) list.insertBefore(n, list.children[i] ?? null); });
    const summary = finish.trim() === list_[list_.length - 1]?.content ? '' : finish.trim(); // usually its last words, already shown above
    replace(tail, ...(summary || after.length ? [h('div', { class: 'phase concl' },
      h('span', { class: 'plabel', text: 'Then' }),
      h('div', null,
        after.length > 0 && h('ul', { class: 'plainlist' }, ...after.map((a) => h('li', { text: a }))),
        summary && h('p', { class: 'thought' }, h('span', { class: 'faint', text: 'Its summary: ' }), ...withKeys(summary))))] : []));
    setPos(fresh || pos === -1 ? -1 : pos);
  }

  replace(root, pick, facts, bar, fallBox, nowBox,
    h('section', { class: 'section', 'aria-labelledby': 'h-steps' },
      h('header', null, h('h2', { id: 'h-steps', text: 'Step by step' }), h('span', { class: 'aside', text: 'what it was told, thought, decided, and what the rules in code let happen' })),
      list, tail),
    h('section', { class: 'section', 'aria-labelledby': 'h-instr' },
      h('header', null, h('h2', { id: 'h-instr', text: 'What shapes it' }), h('span', { class: 'aside', text: 'nothing hidden' })), instr.node));
  const body = Array.from(root.children);
  draw();
  if (all.length) replace(root, ...body);
  const unsub = source.subscribe?.(() => {
    const had = all.length;
    draw();
    if (!had && all.length) replace(root, ...body);
  });
  return { node: root, destroy() { stop(); unsub?.(); fall?.destroy(); now?.destroy(); instr.destroy(); info.stop(); } };
}
