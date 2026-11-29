// Keys: every managed credential, each version of its key, and who is on which version right now.

import { h, icon, status } from '../dom.js';
import { api } from '../api.js';
import { list as words, when } from '../format.js';
import { resource } from '../resource.js';
import { bind, empty, skeleton } from '../components/state.js';

/** @typedef {import('../types.js').Credential} Credential */

/** @param {Credential} c */
function state(c) {
  if (c.tier === 'decoy') return status('neutral', 'eye', 'Decoy');
  if (c.waiting_for_human) return status('warning', 'phone', 'Waiting for a human');
  if (c.rotating) return status('accent', 'refresh', 'Rotating');
  return status('good', 'check', 'Steady');
}

const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });

/** How old the key is and when its tier's schedule rotates it next. @param {Credential} c */
function age(c) {
  if (c.tier === 'decoy') return h('p', { class: 'keyage', text: 'Planted bait: no service uses it, so any login with it is an intruder. Code disables it at once and plants fresh bait.' });
  return h('p', { class: 'keyage' },
    c.created_at ? h('span', null, 'Current key made ', when(c.created_at)) : null,
    h('span', { text: c.rotate_every_days ? `Rotated every ${c.rotate_every_days} days` + (c.next_rotation_at ? `, next on ${day.format(c.next_rotation_at * 1000)}` : '')
      : 'No rotation schedule' }));
}

/** Rotate now, for whoever may: the operator, or a visitor on the public demo. @param {Credential} c @param {import('../main.js').Context} ctx */
function rotateButton(c, ctx) {
  const s = ctx.session();
  if (!s.can_rotate || c.mode === 'plan' || c.tier === 'decoy') return null;
  const why = c.rotating ? 'This key is being rotated right now' : c.waiting_for_human ? 'This key waits for a human'
    : s.demo_paused || (s.demo_busy ? 'The agent is handling an item; one at a time' : '');
  return h('button', { class: 'btn', type: 'button', disabled: Boolean(why), title: why || 'A fresh key now, with zero downtime; nothing needs to leak first',
    onclick: () => ctx.confirmRotate(c.credential) }, icon('refresh'), 'Rotate now');
}

/** @param {import('../main.js').Context} ctx */
export function keys(ctx) {
  const both = resource(async (s) => { const [credentials, services] = await Promise.all([api.credentials(s), api.services(s)]); return { credentials, services }; }, { every: ctx.snapshot ? 0 : 3000 });
  const box = h('div');
  const unsub = bind(box, both, {
    what: 'the keys',
    loading: () => h('div', { class: 'stack' }, skeleton(3, [14, 22, 40]), skeleton(3, [14, 22, 40])),
    isEmpty: (d) => !d.credentials.length,
    empty: () => empty('key', 'No credentials listed', 'List the credentials Halflife should manage, and the services that use them, in halflife.toml.'),
    render: ({ credentials, services }) => h('div', { class: 'stack' }, ...credentials.map((c) => {
      const strangers = Object.values(ctx.store.model.strangers).filter((o) => o.credential === c.credential);
      return h('section', { class: 'section', 'aria-label': c.credential },
        h('header', null, h('h2', { class: 'plain', text: c.credential }), state(c),
          h('span', { class: 'aside', text: [c.owner && `owned by ${c.owner}`, c.tier && `${c.tier} tier`].filter(Boolean).join(' · ') }),
          rotateButton(c, ctx)),
        age(c),
        h('ul', { class: 'rows' }, ...[...c.versions].reverse().map((v) => {
          const version = Number(v.key.split('@v')[1]);
          const kind = v.revoked ? 'revoked' : v.key === c.current_key ? 'current' : 'old';
          const users = services.filter((s) => s.keys.some((k) => k.credential === c.credential && k.version === version));
          const unlisted = users.filter((s) => s.keys.some((k) => k.credential === c.credential && !k.in_inventory)).map((s) => s.service);
          const intruders = strangers.filter((o) => o.key === v.key && !o.cut);
          return h('li', { class: 'row version' },
            h('span', { class: 'kv ' + kind }, icon(kind === 'current' ? 'check' : kind === 'old' ? 'clock' : 'x'), 'v' + version),
            h('span', { class: kind === 'revoked' ? 'faint' : '', text: kind === 'current' ? 'Current' : kind === 'old' ? 'Old, still valid' : 'Revoked: logins are refused' }),
            h('span', { class: users.length || intruders.length ? '' : 'faint' },
              users.length ? `Used by ${words(users.map((s) => s.service))}` : intruders.length ? '' : 'Nobody is on it',
              unlisted.length > 0 && h('span', { class: 'note', text: `${words(unlisted)} ${unlisted.length === 1 ? 'is' : 'are'} not in the inventory` }),
              ...intruders.map((o) => h('span', { class: 'note' }, status('critical', 'userx', `${o.client}, an outside address`)))));
        })));
    })),
  });
  return { node: box, title: 'Keys', destroy() { unsub(); both.stop(); } };
}
