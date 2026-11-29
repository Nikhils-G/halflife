// Contrast is checked from the tokens themselves, light and dark (WCAG 2.2: 4.5:1 for text, 3:1 for status icons).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const css = readFileSync(new URL('../../src/halflife/web/css/tokens.css', import.meta.url), 'utf8');
/** @param {string} block */
const tokens = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\b/g)].map((m) => [m[1], m[2]]));
const light = tokens(css.slice(0, css.indexOf('@media (prefers-color-scheme: dark)')));
const darkAuto = tokens(css.slice(css.indexOf('@media (prefers-color-scheme: dark)'), css.indexOf(':root[data-theme="dark"]')));
const darkChosen = tokens(css.slice(css.indexOf(':root[data-theme="dark"]')));

/** @param {string} hex */
const luminance = (hex) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
/** @param {string} a @param {string} b */
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };

const TEXT = /** @type {const} */ ([
  ['--text', '--bg'], ['--text-2', '--bg'], ['--text-3', '--bg'], ['--text', '--bg-subtle'], ['--text-2', '--bg-subtle'], ['--text-3', '--bg-subtle'],
  ['--text', '--bg-hover'], ['--text-2', '--bg-hover'],
  ['--critical', '--bg'],        // the Stop button's label and field errors
  ['--bg', '--critical'],        // the confirming Stop button
  ['--bg', '--warning'],         // the count of questions waiting
  ['--bg', '--text'],            // primary button, tooltip
  ['--on-accent', '--accent'],
  ['--text', '--warning-wash'], ['--text', '--critical-wash'],
]);
const ICON = /** @type {const} */ ([['--critical', '--bg'], ['--warning', '--bg'], ['--good', '--bg'], ['--neutral', '--bg'], ['--accent', '--bg'], ['--accent', '--bg-hover'], ['--warning', '--warning-wash'], ['--line-strong', '--bg']]);

for (const [name, theme] of /** @type {const} */ ([['light', light], ['dark', darkAuto]])) {
  test(`${name}: text is at least 4.5:1`, () => {
    for (const [fg, bg] of TEXT) assert.ok(contrast(theme[fg], theme[bg]) >= 4.5, `${fg} on ${bg} is ${contrast(theme[fg], theme[bg]).toFixed(2)}:1`);
  });
  test(`${name}: status colours are at least 3:1`, () => {
    for (const [fg, bg] of ICON.filter(([fg]) => fg !== '--line-strong')) assert.ok(contrast(theme[fg], theme[bg]) >= 3, `${fg} on ${bg} is ${contrast(theme[fg], theme[bg]).toFixed(2)}:1`);
  });
}

test('the dark theme is the same whether the system or the person chose it', () => {
  assert.deepEqual(darkChosen, darkAuto);
});
