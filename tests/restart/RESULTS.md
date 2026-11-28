# Restart in the middle of a rotation (kill -9)

Run on 2026-11-28 with the live model. Reproduce: `uv run python tests/live_restart.py`.

1. The watcher saw the leak in `chat-733` and started rotating `orders-db`.
2. At 23:05:07, right after the first service moved, it was killed with SIGKILL. Services at that moment: storefront on v2, worker on v1, cron on v1. Both keys still worked.
3. A new watcher started. From the servers' own state it found: `[{"credential": "orders-db", "new_key": "orders-db@v2", "old_key": "orders-db@v1", "on_old": ["cron", "worker"], "source_id": "chat-733"}]`.
4. It resumed with: "Halflife restarted and found the rotation of orders-db still open: cron, worker still on orders-db@v1, the rest on orders-db@v2. Both keys are valid. The leak came from source chat-733. Resume it: move the services still on the old key, then revoke it."

Tool calls of the resumed run:

- `read_source` → {"kind": "chat", "scanner_findings": [{"evidence_id": "ev_1", "key": "orders-db@v1", "kind": "live_leak", "source_id": "chat-733"}], "source_id": "chat-733", "t
- `list_inventory` → {"credentials": [{"consumers_on_record": ["storefront", "worker"], "credential": "orders-db", "current_key": "orders-db@v2", "owner": "payments-team", "tier": "
- `live_sessions` → {"credential": "orders-db", "sessions": [{"client": "cron", "count": 1, "key": "orders-db@v1", "known_service": true}, {"client": "worker", "count": 1, "key": "
- `roll_consumer` → {"consumer": "cron", "now_on": "orders-db@v2", "rolled": true, "soak_seconds": 6.0}
- `roll_consumer` → {"consumer": "worker", "now_on": "orders-db@v2", "rolled": true, "soak_seconds": 6.0}
- `live_sessions` → {"credential": "orders-db", "sessions": [{"client": "storefront", "count": 1, "key": "orders-db@v2", "known_service": true}, {"client": "cron", "count": 1, "key
- `revoke` → {"key": "orders-db@v1", "proved_dead": true, "revoked": true, "seconds_from_detection": 43}
- `access_log` → {"clients": [{"client": "cron", "failed_logins": 0, "first_seen": "2026-11-28T17:34:45Z", "known_service": true, "last_seen": "2026-11-28T17:35:35Z", "sessions"
- `redact_source` → {"redacted": ["orders-db@v1"], "source_id": "chat-733", "unmanaged_secrets_redacted": 0}
- `file_incident` → {"incident": "INC-001", "note": "a timeline and the outsider activity were appended from the audit log", "outsiders": [], "severity": "exposure"}
- `notify_owner` → {"notified": "payments-team"}

| Check | Result |
| --- | --- |
| killed mid-rotation: services split across two keys | PASS |
| new process found the open rotation from the servers | PASS |
| it knew which source leaked (evidence restored, signature checked) | PASS |
| no second rotation started | PASS |
| old key revoked and proved dead | PASS |
| every service on the new key and healthy | PASS |
| source scrubbed | PASS |
| both audit chains intact | PASS |

Traces: `traces/watch-20261128-230449.jsonl` (before the kill, 34 records) and `traces/watch-20261128-230508.jsonl` (after the restart, 80 records).
