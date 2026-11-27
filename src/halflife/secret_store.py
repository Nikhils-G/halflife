"""Versioned secret folder, the way consumers receive credentials (like a mounted Kubernetes secret)."""
import json
import os
from pathlib import Path

SANDBOX = Path(os.environ.get("HALFLIFE_SANDBOX", ".sandbox"))


class SecretStore:
    def __init__(self, root: Path = SANDBOX / "secrets"):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def read(self, credential: str) -> dict:
        return json.loads((self.root / f"{credential}.json").read_text())

    def write(self, credential: str, data: dict) -> None:
        # write-then-rename, so a reader (or a kill mid-write) never sees half a file
        path = self.root / f"{credential}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.replace(tmp, path)
