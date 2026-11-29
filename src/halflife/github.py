"""Real CI logs from GitHub Actions: each finished run's log becomes a source; scrubbing it deletes the log on GitHub.

GitHub logs cannot be edited, only deleted, so the scrub of a GitHub source deletes that run's logs through the API
(the local copy is redacted as usual). Off unless HALFLIFE_GITHUB_REPO=owner/name and HALFLIFE_GITHUB_TOKEN are set;
the token should be fine-grained: Actions read and write, on that one repository.
"""
import base64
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


FIX_TITLE = "Stop printing the database URL into the build log"


async def propose_fix(http: httpx.AsyncClient, run_id: int, label: str) -> dict:
    """Open a pull request that fixes the workflow whose run leaked a key. The fix itself comes from fixes.workflow_fix
    (rules in code, never the model). A branch per run; a retry reuses it. Never merges."""
    from . import fixes

    repo, token = configured()
    h = _headers(token)
    run = (await http.get(f"{API}/repos/{repo}/actions/runs/{run_id}", headers=h)).raise_for_status().json()
    path = run["path"].split("@")[0]
    found = (await http.get(f"{API}/repos/{repo}/contents/{path}", params={"ref": "main"}, headers=h)).raise_for_status()
    old = base64.b64decode(found.json()["content"]).decode()
    new = fixes.workflow_fix(old)
    if new is None:
        return {"proposed": False, "reason": f"{path} does not print a credential; nothing to fix in code"}
    branch = f"halflife/fix-gh-{run_id}"
    main = (await http.get(f"{API}/repos/{repo}/git/ref/heads/main", headers=h)).raise_for_status().json()
    made = await http.post(f"{API}/repos/{repo}/git/refs", headers=h,
                           json={"ref": f"refs/heads/{branch}", "sha": main["object"]["sha"]})
    if made.status_code != 422:  # 422: the branch exists already (a retry)
        made.raise_for_status()
    current = (await http.get(f"{API}/repos/{repo}/contents/{path}", params={"ref": branch}, headers=h)).raise_for_status()
    if base64.b64decode(current.json()["content"]).decode() != new:
        (await http.put(f"{API}/repos/{repo}/contents/{path}", headers=h, json={
            "message": FIX_TITLE, "content": base64.b64encode(new.encode()).decode(), "sha": current.json()["sha"],
            "branch": branch})).raise_for_status()
    body = (f"Opened by Halflife, the automated leak responder. Run {run_id} printed a live key ({label}) into its "
            "build log. That key is already rotated and proven dead, and the run's log is deleted; this change stops "
            "the next run printing it:\n\n"
            "- the step prints a placeholder instead of the value;\n"
            "- the credential comes from the repository secret `DATABASE_URL`. Actions masks secrets in logs; it does "
            "not mask workflow inputs, and it shows a step's script with inputs already filled in.\n\n"
            "Review and merge it yourself: Halflife never merges.")
    pr = await http.post(f"{API}/repos/{repo}/pulls", headers=h,
                         json={"title": FIX_TITLE, "head": branch, "base": "main", "body": body})
    if pr.status_code == 422:  # a pull request for this branch is already open
        open_prs = (await http.get(f"{API}/repos/{repo}/pulls", headers=h,
                                   params={"head": f"{repo.split('/')[0]}:{branch}", "state": "open"})).json()
        pr_json = open_prs[0] if open_prs else {}
    else:
        pr_json = pr.raise_for_status().json()
    return {"proposed": True, "where": "github", "branch": branch, "files": [path], "pr": pr_json.get("number"),
            "pr_url": pr_json.get("html_url"), "diff": fixes.unified(path, old, new), "merged": False,
            "review": "a human reviews and merges the pull request; Halflife never merges"}
