# The dashboard

`src/halflife/web/`: what `halflife watch` and `halflife demo` serve on http://127.0.0.1:8808. Plain ES modules,
typed with JSDoc and checked by `tsc --strict`; no framework, no bundler, no runtime dependency, no request to any
other host. Running Halflife needs none of the tooling below; Node is for development and CI only.

```
npm ci
npm run check        # strict type check, lint, unit tests (node --test)
npm run e2e          # browser tests (Playwright, Chromium); first time: npx playwright install chromium
```

## Who it is for

| Person | Their question | Where it is answered |
| --- | --- | --- |
| On-call engineer | Is something wrong? Does it need me? | Overview: the state, then "Needs you" with the answer box |
| Security lead | What leaked, was it used, prove it is dead | Incidents → an incident: proof, who used the key, audit chain |
| Platform owner | Is it connected? Which service is on which key? | Connect, Keys |
| A visitor on the public demo | Does it really work unattended, and is it safe? | Leak a key → Activity → the incident → Safety |

Two groups, six places, two levels (a list, then one item). Details of a row open in a drawer, never a third page.
One vocabulary: a **credential** is the managed thing (`orders-db`); a **key** is one version of it (`orders-db@v2`).

## Layout

| File | Job |
| --- | --- |
| `css/tokens.css` | Every colour, size, space and duration, light and dark. `app.css` uses only these |
| `js/api.js` | The one way to the server: timeout, status check, typed `ApiError`. Each function is a path in `/openapi.json` |
| `js/errors.js` | The one place a failure becomes words: calm when you can't fix it, specific when you can; detail to the console |
| `js/resource.js` | Server state: fetch, refresh, cancel a stale request, retry with backoff, keep the last good data |
| `js/stream.js` | The live connection as a state machine; a reconnect resumes after the last event id |
| `js/store.js` | A pure reducer from audit events to what the screen shows. No DOM, so tests run it over `traces/` |
| `js/components/state.js` | Loading, empty, error and stale, in one place, so every list has all of them |
| `js/components/ask.js` | The answer form: never loses what was typed |
| `js/trace.js`, `js/verify.js` | Audit records into runs, steps and a timeline; the hash chain re-checked in the browser (SHA-256 of each raw line without its hash, the same result as the server on every committed record) |
| `js/components/agentview.js`, `waterfall.js`, `auditlog.js` | Inside the agent (one card per decision, replay), its timeline, and the audit log explorer with the tamper test |
| `js/components/map.js`, `charts.js` | The live rotation map and the Insights charts, each with a table twin |
| `js/components/palette.js`, `alerts.js` | ⌘K and the `g` shortcuts; alerts on this device |
| `js/views/` | One file per page |
| `js/types.js` | The shapes of the API and the events, as JSDoc typedefs |

## Rules it is held to, and where each is enforced

| Rule | How |
| --- | --- |
| Five states on every data block | `bind()` in `components/state.js` renders loading (a skeleton in the final shape), empty (what this is for and what to do), error (with Try again), stale (the last data, marked) and success. A view cannot fetch without it |
| No silent failure, no alarming one | `api.js` throws only `ApiError`; only `errors.js` words it. Tests assert no stack trace, status code or "fetch" reaches the screen |
| Never lose input | A draft is saved on every keystroke and reopens after a reload; a failed send keeps the text; a second submit is impossible; leaving with a draft warns |
| Destructive actions confirm | Stop opens a dialog that says what happens to pending calls and to the leaked key |
| Only actions that will work | `GET /v1/session` says what this visitor may do; the public demo never draws Stop or Answer |
| Never invent the API | Every call is a documented endpoint. Gaps are written below as backend requests, not worked around |
| Text, never HTML | Everything shown comes from audit records and goes in as text nodes. Lint forbids `innerHTML`; the content security policy forbids inline script and style |
| Accessible | Landmarks, a skip link, real links and buttons, `aria-current`, a live region for state changes, focus moved to the page on navigation and back to the row when a drawer closes, 44 px touch targets, reduced motion honoured. Status is an icon and a word, never colour alone. Contrast is computed from the tokens in a test (4.5:1 text, 3:1 icons, both themes) |
| Real time, honestly | The connection state is always on screen; a dropped stream shows a banner and what you see is marked as possibly old |
| Small and fast | 88 KB of fonts, no library. A list re-renders only when its data changed; the feed keeps rows and touches only the changed ones |

## Definition of done, per screen

Checked by `tests/e2e/app.spec.js` unless marked (m) for checked by hand.

| Screen | Loading | Empty | Error + retry | Stale | Keyboard | 320 px | No console error |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Overview | skeleton per section | "No incidents yet" with the first step | per section; the rest keeps working | notice with the time | yes | yes | yes |
| Activity | skeleton, then empty after 1.2 s | "Nothing has happened yet" | banner when the stream drops | banner | row → drawer → Esc returns focus | yes | yes |
| Incidents | skeleton | per filter, with "Show all" | yes | yes | filter and rows | yes | yes |
| Incident | skeleton | "This is no longer here" | yes | yes | yes | yes | yes |
| Keys | skeleton | points at `halflife.toml` | yes | yes | yes (m) | yes | yes |
| Safety | skeleton per block | "No rules reported" | per block | yes | Stop and links | yes | yes |
| Connect | skeleton | not applicable: always four rows | yes | yes | copy, test, token (m) | yes | yes |

## Backend requests (not worked around in the UI)

- **Older activity.** `GET /v1/events?before=` exists, but the reducer needs events in order from an alert's start, so
  the feed shows what the stream sent first (about the last 600 events, from an incident boundary). Wanted:
  `GET /v1/incidents/{id}/events` as JSON, so an old incident's actions can be shown on its page.
- **Unanswered count on an incident.** The incident list says `waiting` but not which question; the UI links to
  Overview instead of the question itself. Wanted: `question_id` on the incident.
- **Stop needs a restart.** There is no `POST /v1/resume`; by design today (a stop is investigated by a person), so
  the UI says "until Halflife is restarted" rather than offering a button that does not exist.
