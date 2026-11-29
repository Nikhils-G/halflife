// The live connection. Its state is always known and shown: connecting, live, reconnecting (with backoff) or
// snapshot. A reconnect asks only for what it missed (the last event id), so nothing is replayed or lost.

import { api } from './api.js';

/** @typedef {'connecting'|'live'|'reconnecting'|'snapshot'} Connection */

/**
 * @param {ReturnType<typeof import('./store.js').createStore>} store
 * @param {(state: Connection) => void} onState
 * @param {{snapshot?: boolean}} [opts] snapshot: load once and stop (screenshots, tests, a finished run)
 */
export function connect(store, onState, { snapshot = false } = {}) {
  /** @type {EventSource|null} */
  let source = null;
  /** @type {ReturnType<typeof setTimeout>|undefined} */
  let timer;
  let failures = 0;

  if (snapshot) {
    onState('snapshot');
    api.events({ limit: 2000 }).then((events) => events.forEach(store.dispatch)).catch((err) => console.error('[halflife] snapshot', err));
    return () => {};
  }

  function open() {
    onState(failures ? 'reconnecting' : 'connecting');
    const after = store.model.lastId;
    source = new EventSource('/stream' + (after ? '?after=' + encodeURIComponent(after) : ''));
    source.onopen = () => { failures = 0; onState('live'); };
    source.onmessage = (m) => {
      try { store.dispatch(JSON.parse(m.data)); } catch (err) { console.error('[halflife] unreadable event', err); }
    };
    source.onerror = () => {
      // close and reconnect ourselves, so the next request carries the newest event id
      source?.close();
      failures += 1;
      onState('reconnecting');
      timer = setTimeout(open, Math.min(15000, 500 * 2 ** failures));
    };
  }
  open();
  return () => { clearTimeout(timer); source?.close(); };
}
