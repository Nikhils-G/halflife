"""Stop it happening again: a fix for the cause of a leak, proposed on a branch for a human, never merged.

The model only asks for a fix. This code decides what the fix is, from fixed rules, so nothing written in an
untrusted source can become code. It knows three causes:
- a CI job that dumps its environment into the build log: remove the dump step;
- a key committed in a file (a scanner finding with file and line): empty the value, to be set at deploy time;
- a GitHub Actions workflow that prints a credential it was given as an input: stop printing it and read it from
  the repository secret (Actions masks secrets, not inputs, and shows a step's script with inputs filled in).

The sandbox company's repository lives at .sandbox/repo. Its commits use a bot identity and stay in the sandbox.
"""
import difflib
import re
import subprocess
import threading

from .secret_store import SANDBOX

REPO = SANDBOX / "repo"
BOT = ["-c", "user.name=Halflife", "-c", "user.email=halflife@sandbox.invalid", "-c", "commit.gpgsign=false"]
SENSITIVE = re.compile(r"url|password|passwd|token|secret|key", re.I)
EXPR = re.compile(r"\$\{\{\s*(inputs|secrets|env)\.([A-Za-z0-9_]+)\s*\}\}")
PRINTS = re.compile(r"\b(echo|printf|print)\b")
LOCATION = re.compile(r" at (?P<file>[^\s:]+):(?P<line>\d+) commit ")
REPO_LOCK = threading.Lock()  # one change to the repository at a time: fresh decoy bait can land during a proposal

WORKFLOW = """name: integration-tests
on: [push]
jobs:
  integration-tests:
    runs-on: build-03
    env:
      DEBUG: "true"
    steps:
      - uses: actions/checkout@v4
      - name: Debug env dump
        if: env.DEBUG == 'true'
        run: env | sort
      - name: Run migrations
        run: ./scripts/migrate.sh
        env:
          DATABASE_URL: ${{ secrets.DATABASE_URL }}
      - name: Test
        run: npm test
"""


def git(*args: str, check: bool = True) -> str:
    return subprocess.run(["git", *BOT, *args], cwd=REPO, capture_output=True, text=True, check=check, timeout=20).stdout


def ensure_repo() -> None:
    """The sandbox company's repository: its CI workflow and its deploy settings, on main."""
    if (REPO / ".git").exists():
        return
    (REPO / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (REPO / ".github" / "workflows" / "integration-tests.yml").write_text(WORKFLOW)
    (REPO / "deploy").mkdir(exist_ok=True)
    (REPO / "deploy" / "worker.env").write_text("# worker runtime settings\nQUEUE=orders\nWORKERS=4\n")
    (REPO / "README.md").write_text("# orders\n\nThe orders platform: storefront, worker and cron.\n")
    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "Orders platform")


def commit_on_main(rel: str, text: str, message: str) -> str:
    """A commit on main: the chaos that leaks a key into a file, or fresh decoy bait. Returns the commit hash."""
    ensure_repo()
    with REPO_LOCK:
        git("switch", "-q", "main")
        (REPO / rel).parent.mkdir(parents=True, exist_ok=True)
        (REPO / rel).write_text(text)
        git("add", rel)
        git("commit", "-q", "-m", message)
        return git("rev-parse", "HEAD").strip()


def _propose(branch: str, rel: str, new_text: str, message: str) -> dict:
    """Commit new_text to rel on a fresh branch from main, and come back to main. Never merges."""
    with REPO_LOCK:
        git("switch", "-q", "-C", branch, "main")
        try:
            (REPO / rel).write_text(new_text)
            git("add", rel)
            git("commit", "-q", "-m", message)
            commit = git("rev-parse", "HEAD").strip()
            diff = git("diff", "main", branch, "--", rel)
        finally:
            git("switch", "-q", "main")
    return {"proposed": True, "where": "sandbox repository", "branch": branch, "commit": commit[:12], "files": [rel],
            "diff": diff, "merged": False, "review": "a human reviews and merges it; Halflife never merges"}


def _branch(source_id: str, label: str) -> str:
    return "halflife/fix-" + re.sub(r"[^a-z0-9-]+", "-", f"{source_id}-{label}".lower()).strip("-")


def fix_ci_log(source_id: str, log_text: str, label: str) -> dict | None:
    """The CI log shows an environment dump and the workflow has the dump step: remove the step, turn debug off."""
    rel = ".github/workflows/integration-tests.yml"
    ensure_repo()
    workflow = (REPO / rel).read_text()
    if "env dump" not in log_text or "- name: Debug env dump" not in workflow:
        return None  # a different cause: no rule fits, so no fix rather than a guess
    out, skipping, indent = [], False, None
    for line in workflow.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("- name: Debug env dump"):
            skipping, indent = True, len(line) - len(stripped)
            continue
        if skipping and stripped.startswith("- ") and len(line) - len(stripped) == indent:
            skipping = False
        if not skipping:
            out.append(line.replace('DEBUG: "true"', 'DEBUG: "false"'))
    return _propose(_branch(source_id, label), rel, "".join(out),
                    "Stop dumping the environment into the CI log\n\nThe debug step printed every variable, secrets "
                    "included, into a build log kept for 90 days.")


def fix_committed_value(source_id: str, finding_text: str, value: str, label: str) -> dict | None:
    """A scanner found the key in a committed file: replace it with a reference to the deploy environment.

    The file and line come from the finding, which is untrusted text: only a file the repository tracks, and only
    the exact leaked value on that line, may change. Anything else is no fix."""
    m = LOCATION.search(finding_text)
    if not m:
        return None
    ensure_repo()
    rel, n = m["file"], int(m["line"])
    if rel not in git("ls-files").splitlines():
        return None
    lines = (REPO / rel).read_text().splitlines(keepends=True)
    if not 1 <= n <= len(lines) or not value or value not in lines[n - 1]:
        return None
    name = lines[n - 1].split("=", 1)[0].strip()
    # an empty value, filled in by the deploy: a ${NAME} reference would read like a secret to the redaction rules
    lines[n - 1] = (f"{name}=  # set at deploy time from the secret manager, never committed\n"
                    if re.fullmatch(r"[A-Z][A-Z0-9_]*", name) else lines[n - 1].replace(value, "<set at deploy time>"))
    return _propose(_branch(source_id, label), rel, "".join(lines),
                    f"Load {name or 'the key'} at deploy time instead of committing it")


def workflow_fix(text: str) -> str | None:
    """A GitHub Actions workflow that prints a credential: print a placeholder instead, and read any credential
    given as an input from the repository secret of the same name. None when nothing needs fixing."""
    out, changed = [], False
    for line in text.splitlines(keepends=True):
        m = re.match(r"(\s*(?:-\s+)?run:\s*)(.*)$", line.rstrip("\n"))
        if m and PRINTS.search(m[2]) and any(SENSITIVE.search(name) for _, name in EXPR.findall(m[2])):
            out.append(f'{m[1]}echo "Configuration loaded (credentials are never printed)"\n')
            changed = True
            continue
        new = EXPR.sub(lambda x: "${{ secrets.%s }}" % x[2].upper()
                       if x[1] == "inputs" and SENSITIVE.search(x[2]) else x[0], line)
        changed |= new != line
        out.append(new)
    return "".join(out) if changed else None


def unified(path: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                        f"a/{path}", f"b/{path}"))
