// Browser tests for the dashboard. Dev and CI only: `npm run e2e`.
import { defineConfig } from '@playwright/test';

const PORT = process.env.HALFLIFE_E2E_PORT || '8811'; // a worktree of its own sets its own port

export default defineConfig({
  testDir: 'tests/e2e',
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: 'list',
  expect: { timeout: 10000 }, // a busy CI runner can take longer than the 5 s default to repaint
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: 'retain-on-failure' },
  webServer: { command: 'uv run python tests/e2e/serve.py', url: `http://127.0.0.1:${PORT}/`, reuseExistingServer: !process.env.CI, timeout: 60000,
    env: { HALFLIFE_E2E_PORT: PORT } },
});
