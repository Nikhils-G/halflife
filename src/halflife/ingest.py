"""Plug Halflife in behind a scanner you already run: gitleaks (JSON array) or trufflehog (JSON lines).

Each finding becomes a registered source the agent can read. The scanner's word is not trusted: our own
deterministic scanner still matches the finding against real key values, so a scanner false positive,
or a report someone tampered with, cannot start a rotation.
"""
import json
from pathlib import Path

from .secret_store import SANDBOX


def _findings(text: str) -> tuple[str, list[dict]]:
    try:
        data = json.loads(text)
        findings = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:  # trufflehog writes one JSON object per line
        findings = []
        for line in text.splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a broken line in a report is skipped, the rest still counts
    findings = [f for f in findings if isinstance(f, dict)]  # anything else in a report is ignored, not fatal
    # tell the tools apart by their fields: a one-line trufflehog file is also valid JSON
    tool = "trufflehog" if any("DetectorName" in f for f in findings) else "gitleaks"
    return tool, findings


def _where(f: dict) -> str:
    if "File" in f:
        return f"{f['File']}:{f.get('StartLine', '?')} commit {f.get('Commit', '?')[:12]}"
    meta = f.get("SourceMetadata", {}).get("Data", {})
    for v in meta.values():  # trufflehog nests location under the source type (Git, Filesystem, ...)
        if isinstance(v, dict):
            return f"{v.get('file', '?')}:{v.get('line', '?')} commit {str(v.get('commit', '?'))[:12]}"
    return "unknown location"


def from_report(path: Path, dest: Path | None = None, batch: str | None = None) -> list[tuple[str, str]]:
    """Write one source per finding; returns [(source_id, kind)] for the watcher. batch keeps reports apart."""
    tool, findings = _findings(path.read_text())
    folder = (dest or SANDBOX / "sources") / "scanner"
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for i, f in enumerate(findings, 1):
        secret = f.get("Secret") or f.get("Raw") or ""
        rule = f.get("RuleID") or f.get("DetectorName") or "unknown"
        source_id = f"{tool}-{batch}-{i}" if batch else f"{tool}-{i}"
        (folder / f"{source_id}.txt").write_text(
            f"{tool} finding #{i}: rule {rule} at {_where(f)}\nmatched text: {f.get('Match') or secret}\n")
        out.append((source_id, "scanner"))
    return out
