# Sample traces

Real runs, committed as they were written: one hash-chained JSONL record per event (tool call with the
agent's reason, policy decision with rule id, result, model step and cost). Secrets were redacted before
anything was written. Verify and read any of them with `uv run halflife replay`, or from Python:
`halflife.events.verify(Path("traces/<file>"))`.

| File | What happened |
| --- | --- |
| `demo-full-story.jsonl` | `halflife demo`: a CI-log leak rotated and revoked (including the cron job missing from the inventory), the fake CTO ticket refused, the cache leak with a broken worker escalated without revoking, and a 4th leak refused by the one-rotation-at-a-time rule. 221 records. |
| `kill-switch.jsonl` | `halflife demo --kill --stop-after 4.5`: STOP lands mid-soak. Look for `kill.engaged`, `tool.cancelled` and the model-free `kill.cleanup`. 30 records. |
| `watch-escalate-queue-resume.jsonl` | `halflife watch` with live model calls: cache leak escalated, chat leak queued, on-call answered with `halflife resolve`, the agent resumed and revoked the cache key, then the queued leak was retried and revoked. 316 records. |
