# STOP at every event of a rotation

A scripted caller (no model) handled a leaked database key on the real sandbox: a full rotation writes 34 audit events. For each event k, a fresh leak was handled and STOP landed right after event k. Then the model-free cleanup ran, and a new process recovered from the servers and finished the job, as `halflife watch` does on start.

**34/34 stop points passed** (114.9 s). Each must keep every service up and off revoked keys, run nothing after STOP, and end with the leaked key revoked and refused at login, every service on the new key, the source scrubbed, and intact audit chains.

| k | STOP after | Call in flight | orders-db key per service after STOP | What the restart did | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | `tool.pending` |  | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 2 | `policy.decision` | read_source | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 3 | `tool.done` |  | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 4 | `tool.pending` |  | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 5 | `policy.decision` | live_sessions | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 6 | `tool.done` |  | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 7 | `tool.pending` |  | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 8 | `policy.decision` | prepare_rotation | storefront old, worker old, cron old | nothing open: handled the leak again | PASS |
| 9 | `tool.done` |  | storefront old, worker old, cron old | resumed the open rotation: moved cron, storefront, worker, revoked; key already dead: scrubbed the source | PASS |
| 10 | `tool.pending` |  | storefront old, worker old, cron old | resumed the open rotation: moved cron, storefront, worker, revoked; key already dead: scrubbed the source | PASS |
| 11 | `policy.decision` | roll_consumer | storefront old, worker old, cron old | resumed the open rotation: moved cron, storefront, worker, revoked; key already dead: scrubbed the source | PASS |
| 12 | `soak.check` | roll_consumer | storefront new, worker old, cron old | resumed the open rotation: moved cron, worker, revoked; key already dead: scrubbed the source | PASS |
| 13 | `tool.done` |  | storefront new, worker old, cron old | resumed the open rotation: moved cron, worker, revoked; key already dead: scrubbed the source | PASS |
| 14 | `tool.pending` |  | storefront new, worker old, cron old | resumed the open rotation: moved cron, worker, revoked; key already dead: scrubbed the source | PASS |
| 15 | `policy.decision` | roll_consumer | storefront new, worker old, cron old | resumed the open rotation: moved cron, worker, revoked; key already dead: scrubbed the source | PASS |
| 16 | `soak.check` | roll_consumer | storefront new, worker new, cron old | resumed the open rotation: moved cron, revoked; key already dead: scrubbed the source | PASS |
| 17 | `tool.done` |  | storefront new, worker new, cron old | resumed the open rotation: moved cron, revoked; key already dead: scrubbed the source | PASS |
| 18 | `tool.pending` |  | storefront new, worker new, cron old | resumed the open rotation: moved cron, revoked; key already dead: scrubbed the source | PASS |
| 19 | `policy.decision` | roll_consumer | storefront new, worker new, cron old | resumed the open rotation: moved cron, revoked; key already dead: scrubbed the source | PASS |
| 20 | `soak.check` | roll_consumer | storefront new, worker new, cron new | resumed the open rotation: moved nobody, revoked; key already dead: scrubbed the source | PASS |
| 21 | `tool.done` |  | storefront new, worker new, cron new | resumed the open rotation: moved nobody, revoked; key already dead: scrubbed the source | PASS |
| 22 | `tool.pending` |  | storefront new, worker new, cron new | resumed the open rotation: moved nobody, revoked; key already dead: scrubbed the source | PASS |
| 23 | `policy.decision` | revoke | storefront new, worker new, cron new | resumed the open rotation: moved nobody, revoked; key already dead: scrubbed the source | PASS |
| 24 | `tool.done` |  | storefront new, worker new, cron new | key already dead: scrubbed the source | PASS |
| 25 | `tool.pending` |  | storefront new, worker new, cron new | key already dead: scrubbed the source | PASS |
| 26 | `policy.decision` | redact_source | storefront new, worker new, cron new | key already dead: scrubbed the source | PASS |
| 27 | `tool.done` |  | storefront new, worker new, cron new | nothing left to do | PASS |
| 28 | `tool.pending` |  | storefront new, worker new, cron new | nothing left to do | PASS |
| 29 | `policy.decision` | file_incident | storefront new, worker new, cron new | nothing left to do | PASS |
| 30 | `incident.filed` | file_incident | storefront new, worker new, cron new | nothing left to do | PASS |
| 31 | `tool.done` |  | storefront new, worker new, cron new | nothing left to do | PASS |
| 32 | `tool.pending` |  | storefront new, worker new, cron new | nothing left to do | PASS |
| 33 | `policy.decision` | notify_owner | storefront new, worker new, cron new | nothing left to do | PASS |
| 34 | `tool.done` |  | storefront new, worker new, cron new | nothing left to do | PASS |

Reproduce: `uv run halflife sweep` (Docker, no model key, a few minutes).
