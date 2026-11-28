"""Real CI logs from GitHub Actions: each finished run's log becomes a source; scrubbing it deletes the log on GitHub.

GitHub logs cannot be edited, only deleted, so the scrub of a GitHub source deletes that run's logs through the API
(the local copy is redacted as usual). Off unless HALFLIFE_GITHUB_REPO=owner/name and HALFLIFE_GITHUB_TOKEN are set;
the token should be fine-grained: Actions read and write, on that one repository.
"""
import io
import os
import zipfile

import httpx

from .secret_store import SANDBOX

API = "https://api.github.com"


def configured() -> tuple[str, str] | None:
    repo, token = os.environ.get("HALFLIFE_GITHUB_REPO"), os.environ.get("HALFLIFE_GITHUB_TOKEN")
    return (repo, token) if repo and token else None


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


async def finished_runs(http: httpx.AsyncClient) -> list[dict]:
    repo, token = configured()
    r = await http.get(f"{API}/repos/{repo}/actions/runs", params={"status": "completed", "per_page": 10},
                       headers=_headers(token))
    r.raise_for_status()
    return r.json().get("workflow_runs", [])


async def fetch_new(http: httpx.AsyncClient, seen: set[int]) -> list[str]:
    """Write the logs of finished runs not seen before to sources/ci/gh-<run id>.log; returns their source ids."""
    repo, token = configured()
    out = []
    for run in await finished_runs(http):
        if run["id"] in seen:
            continue
        seen.add(run["id"])
        logs = await http.get(f"{API}/repos/{repo}/actions/runs/{run['id']}/logs", headers=_headers(token),
                              follow_redirects=True)
        if logs.status_code != 200:  # already deleted, or expired
            continue
        with zipfile.ZipFile(io.BytesIO(logs.content)) as z:
            text = "\n".join(z.read(n).decode("utf-8", "replace") for n in sorted(z.namelist()) if n.endswith(".txt"))
        (SANDBOX / "sources" / "ci").mkdir(parents=True, exist_ok=True)
        (SANDBOX / "sources" / "ci" / f"gh-{run['id']}.log").write_text(
            f"GitHub Actions run {run['id']} ({run.get('name')}, {run.get('html_url')})\n{text}")
        out.append(f"gh-{run['id']}")
    return out


async def delete_logs(http: httpx.AsyncClient, run_id: int) -> bool:
    repo, token = configured()
    r = await http.delete(f"{API}/repos/{repo}/actions/runs/{run_id}/logs", headers=_headers(token))
    return r.status_code == 204


def leak(database_url: str, workflow: str = "leak.yml") -> str:
    """Demo chaos: start the demo repo's workflow, which prints the URL into its log like a careless CI job."""
    if not configured():
        raise SystemExit("set HALFLIFE_GITHUB_REPO and HALFLIFE_GITHUB_TOKEN first (docs/CONNECT.md)")
    repo, token = configured()
    r = httpx.post(f"{API}/repos/{repo}/actions/workflows/{workflow}/dispatches", headers=_headers(token),
                   json={"ref": "main", "inputs": {"database_url": database_url}}, timeout=15)
    r.raise_for_status()
    return f"github:{repo}"
