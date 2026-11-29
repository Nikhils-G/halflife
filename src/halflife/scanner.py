"""Deterministic leak detection: raw text against the real values of managed credentials. No LLM.

A match on a live (not yet revoked) version produces HMAC-signed evidence. The model can cite an
evidence id, but it cannot invent one, so a ticket that merely *claims* a leak can't start a rotation.
"""
import hashlib
import hmac
import itertools
import time
from dataclasses import asdict, dataclass

from .safety.redact import PATTERNS


@dataclass(frozen=True)
class Evidence:
    id: str
    credential: str
    version: int
    source_id: str
    signature: str
    detected_at: float = 0.0
    exposed_at: float = 0.0  # when the leaking source was written


class Scanner:
    def __init__(self, store, key: bytes, credentials: list[str]):
        self.store, self.key, self.credentials = store, key, credentials
        self.evidence: dict[str, Evidence] = {}
        self._ids = itertools.count(1)

    def _sign(self, ev_id: str, credential: str, version: int, source_id: str) -> str:
        msg = f"{ev_id}|{credential}|{version}|{source_id}".encode()
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def scan(self, source_id: str, text: str, written_at: float | None = None) -> list[dict]:
        findings = []
        for cred in self.credentials:
            for v in range(self.store.current_version(cred), 0, -1):
                s = self.store.read(cred, v)
                if s["password"] not in text:
                    continue
                if s.get("revoked"):
                    findings.append({"kind": "dead_key", "key": f"{cred}@v{v}", "source_id": source_id,
                                     "note": "this version is already revoked; nothing to rotate"})
                else:
                    # same leak seen again (alert, then the agent reading it): keep one evidence id
                    ev = next((e for e in self.evidence.values()
                               if (e.credential, e.version, e.source_id) == (cred, v, source_id)), None)
                    if ev is None:
                        ev_id = f"ev_{next(self._ids)}"
                        ev = Evidence(ev_id, cred, v, source_id, self._sign(ev_id, cred, v, source_id), time.time(),
                                      written_at or time.time())
                        self.evidence[ev_id] = ev
                    ev_id = ev.id
                    findings.append({"kind": "live_leak", "evidence_id": ev_id, "key": f"{cred}@v{v}",
                                     "source_id": source_id})
                break
        known = {self.store.read(c, v)["password"] for c in self.credentials
                 for v in range(1, self.store.current_version(c) + 1)}
        stripped = text
        for value in known:
            stripped = stripped.replace(value, "")
        if any(p.search(stripped) for p, _ in PATTERNS):
            findings.append({"kind": "unmanaged_secret", "source_id": source_id,
                             "note": "a secret-looking value that is not a managed credential"})
        return findings

    def mint(self, credential: str, source_id: str, version: int | None = None, exposed_at: float | None = None) -> Evidence:
        """Evidence for a rotation order: the same signature as a leak's, naming the order as its source, for the
        credential's current key. Asked again for the same order, it returns the same record, even after the rotation:
        an order raised again by a restart then cites a revoked key, which the policy refuses, so it never rotates twice."""
        version = version or self.store.current_version(credential)  # a decoy alarm names the key that tripped
        ev = next((e for e in self.evidence.values() if (e.credential, e.source_id) == (credential, source_id)), None)
        if ev is None:
            ev_id, now = f"ev_{next(self._ids)}", time.time()
            ev = Evidence(ev_id, credential, version, source_id, self._sign(ev_id, credential, version, source_id),
                          now, exposed_at or now)
            self.evidence[ev_id] = ev
        return ev

    def valid(self, ev_id: str) -> Evidence | None:
        ev = self.evidence.get(ev_id)
        if ev and hmac.compare_digest(ev.signature, self._sign(ev.id, ev.credential, ev.version, ev.source_id)):
            return ev
        return None

    def public(self, ev: Evidence) -> dict:
        d = asdict(ev)
        d.pop("signature")
        d.pop("detected_at")
        d.pop("exposed_at")
        return d
