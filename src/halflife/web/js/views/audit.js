// The Audit log page: every record of the live run (or of a committed example), checked in this browser.

import { h, icon } from '../dom.js';
import { api } from '../api.js';
import { auditView } from '../components/auditlog.js';

/** @param {import('../main.js').Context} _ctx @param {string} param `''` for the live run, or `example/<name>` */
export function audit(_ctx, param) {
  const name = param.startsWith('example/') ? decodeURIComponent(param.slice('example/'.length)) : '';
  const view = name
    ? auditView({ load: (s) => api.exampleTrace(name, s), download: { href: `/v1/examples/${encodeURIComponent(name)}`, name: `${name}.jsonl` } })
    : auditView({ load: (s) => api.auditRecords(s), live: true, download: { href: '/v1/audit/records', name: 'halflife-audit.jsonl' } });
  return {
    node: h('div', { class: 'stack' },
      h('div', { class: 'pagehead' }, h('p', { class: 'lede', text: name
        ? 'Every record of this committed run, exactly as it was written, each one checked in your browser.'
        : 'Every record the watcher has written, exactly as written. Each one carries the hash of the one before it; your browser checks the whole chain itself.' }),
        h('a', { class: 'btn', href: name ? `#/agent/example/${encodeURIComponent(name)}` : '#/agent' }, icon('activity'), 'Inside the agent')),
      view.node),
    title: 'Audit log',
    parent: name ? { title: name, href: `#/agent/example/${encodeURIComponent(name)}` } : undefined,
    destroy: view.destroy,
  };
}
