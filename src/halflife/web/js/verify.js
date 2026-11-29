// Checks an audit log's hash chain in the browser, so nobody has to take the server's word for it.
// Each record is written as JSON with sorted keys and carries `hash`, the SHA-256 of the record without that field.
// Removing the `"hash": "...", ` text from the raw line gives exactly the text that was hashed (keys are sorted, so
// `hash` always sits between `data` and `prev`), and `prev` must equal the hash of the record before it.
// No DOM here: tests/web/verify.test.js runs it over every committed trace in Node.

const GENESIS = '0'.repeat(64);
const HASH_FIELD = /"hash": "([0-9a-f]{64})", /;

/** @param {string} text @returns {Promise<string>} */
async function sha256(text) {
  const bytes = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * @typedef {{index: number, seq: number|null, ok: boolean, reason: string, hash: string, prev: string, after: boolean,
 *   event: import('./types.js').AuditEvent|null}} CheckedRecord
 * @typedef {{ok: boolean, count: number, firstBroken: number|null, anchored: boolean, available: boolean,
 *   records: CheckedRecord[]}} ChainCheck
 */

/** True where this browser can compute SHA-256 (a secure page: HTTPS or this machine). */
export const canVerify = () => Boolean(globalThis.crypto?.subtle);

/**
 * Verify every line of a JSONL audit log.
 * A log that starts at record 1 must start from the genesis hash. A slice of a longer log (one incident's records)
 * starts mid-chain: its first `prev` is taken as the anchor and `anchored` is set.
 * Records after the first failure are marked `after`: once a link is broken, nothing behind it can be trusted.
 * @param {string} text @returns {Promise<ChainCheck>}
 */
export async function verifyChain(text) {
  const lines = text.split('\n').filter((l) => l.trim());
  /** @type {CheckedRecord[]} */
  const records = [];
  if (!canVerify()) return { ok: false, count: lines.length, firstBroken: null, anchored: false, available: false, records };
  let prev = '';
  let firstBroken = null;
  let anchored = false;
  const digests = await Promise.all(lines.map((l) => sha256(l.replace(HASH_FIELD, '')))); // all at once: a long log stays fast
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    /** @type {any} */
    let event = null;
    try { event = JSON.parse(line); } catch { /* reported below */ }
    const claimed = HASH_FIELD.exec(line)?.[1] ?? '';
    let ok = true;
    let reason = 'Matches its hash and links to the record before it';
    if (!event || !claimed) {
      ok = false;
      reason = 'This line is not a readable audit record';
    } else {
      if (i === 0) {
        anchored = event.seq !== 1;
        prev = anchored ? event.prev : GENESIS;
      }
      if (event.prev !== prev) {
        ok = false;
        reason = 'Its link does not point at the record before it: a record was removed or reordered';
      } else if (digests[i] !== claimed) {
        ok = false;
        reason = 'Its content no longer matches its hash: it was changed after it was written';
      }
    }
    if (!ok && firstBroken === null) firstBroken = i;
    records.push({ index: i, seq: event?.seq ?? null, ok, reason, hash: claimed, prev: event?.prev ?? '', after: firstBroken !== null && i > firstBroken, event });
    prev = claimed;
  }
  return { ok: firstBroken === null, count: lines.length, firstBroken, anchored, available: true, records };
}

/**
 * The tamper test: the same log with one character changed inside record `index`'s data, on a copy.
 * Returns the changed text and the value before and after (clipped around the change), for "x became y".
 * @param {string} text @param {number} index
 * @returns {{text: string, before: string, after: string}|null}
 */
export function tamper(text, index) {
  const lines = text.split('\n');
  const real = lines.map((l, i) => [l, i]).filter(([l]) => String(l).trim());
  const target = real[index];
  if (!target) return null;
  const line = String(target[0]);
  const start = line.indexOf('"data": {') + '"data": {'.length;
  // the first letter or digit inside a string value of the data: change it to another of the same kind
  for (let i = start; i < line.length; i++) {
    const c = line[i];
    if (/[a-z0-9]/i.test(c) && line[i - 1] !== '\\' && inValue(line, start, i)) {
      const swap = /[0-9]/.test(c) ? String((Number(c) + 1) % 10) : c === 'a' ? 'e' : c === 'A' ? 'E' : /[A-Z]/.test(c) ? 'A' : 'a';
      lines[Number(target[1])] = line.slice(0, i) + swap + line.slice(i + 1);
      let a = i; // the string value around the change, between its quotes
      while (!(line[a - 1] === '"' && line[a - 2] !== '\\')) a--;
      let b = i;
      while (b < line.length && !(line[b] === '"' && line[b - 1] !== '\\')) b++;
      const value = line.slice(a, b);
      const around = (/** @type {string} */ s) => (i - a > 20 ? '…' : '') + s.slice(Math.max(0, i - a - 20), i - a + 20) + (s.length > i - a + 20 ? '…' : '');
      return { text: lines.join('\n'), before: around(value), after: around(value.slice(0, i - a) + swap + value.slice(i - a + 1)) };
    }
  }
  return null;
}

/** Whether position i sits inside a JSON string that is a value (after a colon), not a key. @param {string} line @param {number} from @param {number} i */
function inValue(line, from, i) {
  let inString = false;
  let isValue = false;
  for (let k = from; k < i; k++) {
    if (line[k] === '"' && line[k - 1] !== '\\') {
      if (!inString) isValue = /:\s*$/.test(line.slice(from, k));
      inString = !inString;
    }
  }
  return inString && isValue;
}
