// Lint for the dashboard (src/halflife/web) and its tests. Dev and CI only.
import js from '@eslint/js';
import globals from 'globals';

export default [
  js.configs.recommended,
  {
    files: ['src/halflife/web/js/**/*.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: globals.browser },
    rules: {
      eqeqeq: ['error', 'smart'],
      'no-console': ['error', { allow: ['error', 'warn'] }],
      'no-var': 'error',
      'prefer-const': 'error',
      // everything on screen comes from audit records: it goes in as text, never as HTML
      'no-restricted-syntax': ['error',
        { selector: "AssignmentExpression[left.property.name=/^(innerHTML|outerHTML)$/]", message: 'Build nodes with h(); never assign HTML.' },
        { selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|write)$/]", message: 'Build nodes with h(); never insert HTML.' },
        { selector: "CallExpression[callee.name='eval']", message: 'No eval.' }],
    },
  },
  { files: ['tests/**/*.js', 'eslint.config.js', 'playwright.config.js'], languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: globals.node } },
];
