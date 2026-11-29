# Live demo hardening: proofs

The public demo runs unattended on a shared box, so five things must hold even when visitors misbehave. Each is
shown by running it, not by reading config. Script: a public watcher (`halflife watch --public`) on the real sandbox
with the real model, run on Sun 29 Nov 2026 (about ₹2.50 of model calls). The output below is unedited apart from the
audit file name.

| What must hold | How it is enforced | Shown below |
| --- | --- | --- |
| The sandbox can't starve the box | `mem_limit`, `cpus`, `pids_limit` per container in `docker-compose.yml` | Docker reports the limits it applied |
| Pressing Leak a key again and again does nothing extra | one incident at a time, and 60 s after an injection | 30 rapid presses: 1 accepted, 29 refused |
| At most 3 rotations an hour | `rate.max_rotations_per_hour` in the policy, kept across restarts | the 4th `prepare_rotation` blocked by that rule |
| A visitor can't stop the demo, and a Stop doesn't take it down for good | Stop needs the operator token; a public watcher exits non-zero a minute after a Stop, so systemd restarts it | 401 for a visitor; exit code 75 63 s after the operator's Stop |
| A day's model spend is capped | `HALFLIFE_DAILY_BUDGET_INR` (100 on the live demo), kept across restarts | with the day's spend over the cap: Leak a key refused with the reason, no run started |

```
[15:48:55] == fresh sandbox with the new compose file
[15:49:06] == container limits, as Docker applied them
/agentware-cron-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
/agentware-postgres-1 mem_bytes=402653184 nano_cpus=1000000000 pids=128
/agentware-storefront-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
/agentware-valkey-1 mem_bytes=100663296 nano_cpus=500000000 pids=64
/agentware-worker-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
[15:49:06] == session 1: public watcher, live model, operator token set
[15:49:10] audit log .sandbox/runs/watch-….jsonl
[15:49:10] == 30 rapid presses of Leak a key
[15:49:10]   press 1: {"injected":"leak-ticket"}
[15:49:10]   accepted=1 refused_busy=29
[15:49:48] == rotations until the hourly limit says no (at most 6 more incidents)
[15:49:48]   rotations done=1  blocked by rate.max_rotations_per_hour=0
[15:50:36]   rotations done=2  blocked by rate.max_rotations_per_hour=0
[15:51:27]   rotations done=3  blocked by rate.max_rotations_per_hour=0
[15:51:46]   rotations done=3  blocked by rate.max_rotations_per_hour=1
[15:51:46]   FINAL: rotations=3 rate_blocks=1 runs=4
  blocked: prepare_rotation rate.max_rotations_per_hour 
[15:51:46] == a visitor's Stop (no token) is refused
  POST /v1/stop with X-Halflife-Client, no token -> 401
{"public":true,"can_stop":false,"can_answer":false,"can_leak":true,"needs_token":false,"demo_busy":false,"demo_paused":null}
[15:51:46] == the operator's Stop (with the token): the public watcher must exit non-zero about 60 s later
{"stopped":true,"cancelled_tasks":0}
{"public":true,"can_stop":false,"can_answer":false,"can_leak":true,"needs_token":false,"demo_busy":false,"demo_paused":"Stopped by the operator. The demo restarts by itself within about a minute."}
[15:52:49]   watcher exited with code 75 after 63 s
[15:52:49]   spend saved in watch.json: {'day': '2026-11-29', 'inr': 2.4779}
[15:52:49] == session 2: same day, restart with a ₹1 cap (already spent more): paused at once, nothing new runs
{"public":true,"can_stop":false,"can_answer":false,"can_leak":true,"needs_token":false,"demo_busy":false,"demo_paused":"Today's demo budget (₹1 of model calls) is used up. It resets at 05:30 IST."}
{"busy":"Today's demo budget (₹1 of model calls) is used up. It resets at 05:30 IST."}
[15:53:05]   session 2: runs started=0  watch.budget_exhausted events=1
[15:53:05] == done
```

## On the live demo itself, after deploying commit `3bd3daf` (Sun 29 Nov 2026, 16:10 IST)

```
== visitor Stop on the live site
POST /v1/stop (X-Halflife-Client, no token) -> 401
{"public":true,"can_stop":false,"can_answer":false,"can_leak":true,"needs_token":false,"demo_busy":false,"demo_paused":null}
== 10 rapid Leak presses on the live site
      9 {"busy":"The agent is still on the last incident. Watch it under Activity, then leak another."}
      1 {"injected":"gitleaks"}
== on the box (read-only)
/halflife-worker-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
/halflife-cron-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
/halflife-storefront-1 mem_bytes=167772160 nano_cpus=500000000 pids=64
/halflife-postgres-1 mem_bytes=402653184 nano_cpus=1000000000 pids=128
/halflife-valkey-1 mem_bytes=100663296 nano_cpus=500000000 pids=64
halflife-worker-1 46.77MiB / 160MiB
halflife-cron-1 46.57MiB / 160MiB
halflife-storefront-1 46.88MiB / 160MiB
halflife-postgres-1 31.15MiB / 384MiB
halflife-valkey-1 3.492MiB / 96MiB
watcher pid 2231900: HALFLIFE_DAILY_BUDGET_INR=100
ActiveState=active
Restart=on-failure
```

## The since-launch ledger survives a full sandbox reset (Sun 29 Nov 2026, 17:52 IST)

A public watcher with the real model; a visitor presses Leak a key; then `halflife up` wipes the sandbox (new
credentials, no incidents) and the watcher starts again. Output unedited:

```
[17:51:49] == watcher starts (first start reads back older watcher logs on this machine)
  ledger: incidents=6 proven_dead=5 chain_ok=True by_trigger={'before the ledger': 6} | newest: n=7 INC-004 ci-4471 trigger=before the ledger trace_kept=True
[17:51:52] == a visitor presses Leak a key
{"injected":"leak-ci"}
  ledger: incidents=7 proven_dead=6 chain_ok=True by_trigger={'before the ledger': 6, 'visitor': 1} | newest: n=8 INC-001 ci-4471 trigger=visitor trace_kept=True
  trace of entry 8 -> 200
[17:52:38] == full sandbox reset (halflife up: new credentials, incidents and state wiped)
  incidents left in the sandbox tracker: 0
  ledger: incidents=7 proven_dead=6 chain_ok=True by_trigger={'before the ledger': 6, 'visitor': 1} | newest: n=8 INC-001 ci-4471 trigger=visitor trace_kept=True
  after the reset, trace of entry 8 -> 200
  /v1/incidents (this sandbox) now lists 0 incidents
[17:52:52] == done
```
