"""Versioned secret folder, the way consumers receive credentials (like a mounted Kubernetes secret).

Layout: <root>/<credential>/v<N>.json plus current.json pointing at the version new consumers use.
Old versions stay readable until revoke, so a consumer can always roll back.
"""
import json
import os
from pathlib import Path

SANDBOX = Path(os.environ.get("HALFLIFE_SANDBOX", ".sandbox"))


def _atomic_write(path: Path, data: dict) -> None:
    # write-then-rename, so a reader (or a kill mid-write) never sees half a file
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


class SecretStore:
    def __init__(self, root: Path | None = None):
        self.root = root or SANDBOX / "secrets"
        self.root.mkdir(parents=True, exist_ok=True)

    def current_version(self, credential: str) -> int:
        return json.loads((self.root / credential / "current.json").read_text())["version"]

    def read(self, credential: str, version: int | None = None) -> dict:
        version = version or self.current_version(credential)
        return json.loads((self.root / credential / f"v{version}.json").read_text())

    def add_version(self, credential: str, data: dict) -> None:
        folder = self.root / credential
        folder.mkdir(parents=True, exist_ok=True)
        _atomic_write(folder / f"v{data['version']}.json", data)

    def set_current(self, credential: str, version: int) -> None:
        _atomic_write(self.root / credential / "current.json", {"version": version})

    def mark_revoked(self, credential: str, version: int, **facts) -> None:
        # kept on disk (sandbox only) so leaks of a dead key can still be recognised and redacted
        _atomic_write(self.root / credential / f"v{version}.json",
                      {**self.read(credential, version), "revoked": True, **facts})

    def all_values(self) -> dict[str, str]:
        """Every password on disk -> its label, for redaction."""
        out = {}
        for f in self.root.glob("*/v*.json"):
            d = json.loads(f.read_text())
            out[d["password"]] = f"{d['credential']}@v{d['version']}"
        return out
