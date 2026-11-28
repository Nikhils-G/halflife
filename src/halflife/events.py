"""One append-only, hash-chained event stream: the audit trail, the trace and the monitor feed.

Every record carries the hash of the one before it, so editing or deleting a line breaks the chain.
Records are redacted before they are hashed or written: no raw secret ever reaches disk here.
"""
import asyncio
import hashlib
import json
import os
import time
from pathlib import Path

from .safety.redact import redact_tree
from .secret_store import SANDBOX

RUNS = SANDBOX / "runs"
GENESIS = "0" * 64


def _digest(record: dict) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


class EventLog:
    def __init__(self, run_id: str, redact=lambda s: s, root: Path = RUNS):
        root.mkdir(parents=True, exist_ok=True)
        self.run_id, self.redact = run_id, redact
        self.path = root / f"{run_id}.jsonl"
        self.prev, self.seq = GENESIS, 0
        if self.path.exists() and self.path.stat().st_size:  # same run id again: continue the chain, never fork it
            last = json.loads(self.path.read_text().splitlines()[-1])
            self.prev, self.seq = last["hash"], last["seq"]
        self.subscribers: set[asyncio.Queue] = set()
        self.seq_run_start = 0

    def emit(self, type: str, **data) -> dict:
        self.seq += 1
        if type == "run.start":
            self.seq_run_start = self.seq  # identifies the incident in progress (used to de-duplicate pages)
        record = {"seq": self.seq, "ts": round(time.time(), 3), "run": self.run_id, "type": type,
                  "data": redact_tree(json.loads(json.dumps(data, default=str)), self.redact), "prev": self.prev}
        record["hash"] = self.prev = _digest(record)
        with self.path.open("a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        # the head anchor lives outside the log, so cutting records off the end is detected too
        tmp = self.path.with_suffix(".head.tmp")
        tmp.write_text(json.dumps({"seq": self.seq, "hash": self.prev}))
        os.replace(tmp, self.path.with_suffix(".head"))
        for q in self.subscribers:
            q.put_nowait(record)
        return record


def verify(path: Path) -> tuple[bool, int, str]:
    """Walk the chain. Returns (ok, records checked, problem)."""
    prev, n = GENESIS, 0
    for n, line in enumerate(path.read_text().splitlines(), 1):
        record = json.loads(line)
        claimed = record.pop("hash")
        if record["prev"] != prev:
            return False, n, f"record {n}: chain broken (prev hash mismatch)"
        if _digest(record) != claimed:
            return False, n, f"record {n}: content was modified"
        prev = claimed
    head = path.with_suffix(".head")
    if head.exists():
        anchor = json.loads(head.read_text())
        if anchor != {"seq": n, "hash": prev}:
            return False, n, f"head anchor says {anchor['seq']} records; the log has {n} (truncated or rewritten)"
        return True, n, "chain intact, head anchor matches"
    return True, n, "chain intact (no head anchor to check truncation against)"
