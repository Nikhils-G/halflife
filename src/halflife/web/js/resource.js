// Server state lives here, not in the views: one place fetches, refreshes, retries with backoff, cancels a
// stale request and keeps the last good data when a refresh fails.
// shortcut: no shared cache between views; add one if two views ever need the same list at once.

/**
 * @template T
 * @typedef {{status: 'loading'|'ready'|'error', data: T|undefined, error: unknown, stale: boolean, at: number}} State
 */

/**
 * @template T
 * @param {(signal: AbortSignal) => Promise<T>} fetcher
 * @param {{every?: number}} [opts] refresh interval in ms (0 = load once)
 */
export function resource(fetcher, { every = 0 } = {}) {
  /** @type {State<T>} */
  let state = { status: 'loading', data: undefined, error: null, stale: false, at: 0 };
  /** @type {Set<(s: State<T>) => void>} */
  const subs = new Set();
  /** @type {AbortController|null} */
  let ctrl = null;
  /** @type {ReturnType<typeof setTimeout>|undefined} */
  let timer;
  let failures = 0;
  let stopped = false;

  /** @param {State<T>} next */
  const set = (next) => { state = next; for (const fn of subs) fn(state); };
  /** @param {number} ms */
  const schedule = (ms) => { clearTimeout(timer); if (!stopped && ms > 0) timer = setTimeout(load, ms); };

  async function load() {
    ctrl?.abort();
    const mine = (ctrl = new AbortController());
    try {
      const data = await fetcher(mine.signal);
      if (mine.signal.aborted || stopped) return;
      failures = 0;
      set({ status: 'ready', data, error: null, stale: false, at: Date.now() });
      schedule(document.hidden ? 0 : every);
    } catch (error) {
      if (mine.signal.aborted || stopped) return; // a newer request replaced this one
      failures += 1;
      // keep what we had: a failed refresh never blanks a screen that was showing data
      set({ ...state, status: state.data === undefined ? 'error' : 'ready', error, stale: state.data !== undefined });
      schedule(Math.min(15000, 1000 * 2 ** (failures - 1)));
    }
  }

  const onVisible = () => { if (!document.hidden && every) load(); };
  document.addEventListener('visibilitychange', onVisible);
  load();

  return {
    get state() { return state; },
    /** @param {(s: State<T>) => void} fn */
    subscribe(fn) { subs.add(fn); fn(state); return () => subs.delete(fn); },
    refresh: load,
    stop() { stopped = true; ctrl?.abort(); clearTimeout(timer); subs.clear(); document.removeEventListener('visibilitychange', onVisible); },
  };
}
