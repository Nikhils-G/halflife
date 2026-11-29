"""Who used a leaked key: from the Postgres server log (connections, statements, failed logins), or from a SaaS
provider's request log (calls per route, refunds, refused calls). Both come out in the same shape.

Postgres runs with log_connections and a prefix that records the client's address; statements are logged
only for the two app identities. Everything an outsider controls (its name, its SQL) is reduced to counts
before it reaches the model: a verb and a table name, nothing else.
"""
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timezone

LINE = re.compile(r"^(?P<ts>\S+) \[(?P<pid>\d+)\] u=(?P<user>\S+) h=(?P<host>\S+) a=.*? "
                  r"(?P<level>LOG|FATAL|ERROR):  (?P<msg>.*)$")
STATEMENT = re.compile(r"^(?:statement|execute [^:]*): (?P<sql>.*)$")
TABLE = re.compile(r"\b(?:FROM|INTO|UPDATE|TABLE|JOIN|COPY)\s+\"?([A-Za-z0-9_.]+)", re.I)
VERBS = {"SELECT", "INSERT", "UPDATE", "DELETE", "COPY", "ALTER", "DROP", "CREATE", "TRUNCATE", "GRANT"}
REFUSED = ("password authentication failed", "not permitted to log in")
COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)


def _ts(raw: str) -> float:
    # docker writes RFC 3339 with nanoseconds; Python parses microseconds
    head, _, frac = raw.rstrip("Z").partition(".")
    return datetime.fromisoformat(f"{head}.{(frac + '000000')[:6]}+00:00").timestamp()


def read_postgres(since: float) -> list[str]:
    """Server log lines since a unix time, through Docker (no shared log file, so reset can always clean up)."""
    stamp = datetime.fromtimestamp(since, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = subprocess.run(["docker", "compose", "logs", "--no-log-prefix", "--timestamps", "--since", stamp,
                          "postgres"], capture_output=True, text=True, timeout=20)
    return out.stdout.splitlines()


def summarise(lines: list[str], identities: set[str], label, known: set[str] | None,
              ignore_failures_until: float | None = None) -> list[dict]:
    """Per client label: sessions, statement counts by verb and table, failed logins.

    label(addr) names a client (a service name, or external-N); known is the set of service labels, or None
    when the service map is unknown. Failed logins at or before ignore_failures_until are Halflife's own proof
    that the old key is dead, not someone else's.
    """
    clients: dict[str, dict] = {}
    for line in lines:
        m = LINE.match(line)
        if not m or m["user"] not in identities:
            continue
        msg = m["msg"]
        refused = m["level"] == "FATAL" and any(r in msg for r in REFUSED)
        if refused and ignore_failures_until is not None and _ts(m["ts"]) <= ignore_failures_until:
            continue  # Halflife's own proof login: not a client at all
        who = label(m["host"])
        c = clients.setdefault(who, {"client": who, "known_service": None if known is None else who in known,
                                     "sessions": 0, "statements": defaultdict(int), "failed_logins": 0,
                                     "first_seen": m["ts"][:19] + "Z", "last_seen": m["ts"][:19] + "Z"})
        c["last_seen"] = m["ts"][:19] + "Z"
        if msg.startswith("connection authorized"):
            c["sessions"] += 1
        elif refused:
            c["failed_logins"] += 1
        elif (s := STATEMENT.match(msg)) and c["known_service"] is not True:  # services' heartbeats are noise
            sql = COMMENTS.sub(" ", s["sql"]).strip()
            verb = sql.split(None, 1)[0].upper() if sql else ""
            if verb in VERBS:
                t = TABLE.search(sql)
                table = t[1].lower() if t and re.fullmatch(r"[a-z0-9_.]{1,30}", t[1].lower()) else "(other)"
                c["statements"][f"{verb} {table}"] += 1
    for c in clients.values():
        c["statements"] = dict(c["statements"])
        if c["known_service"]:
            del c["statements"]
    return list(clients.values())


def summarise_http(rows: list[dict], label, known: set[str] | None, ignore_failures_until: float | None = None) -> list[dict]:
    """A provider's request rows, per client label, in the same shape as the database summary: sessions are calls that
    the key authorised, statements count them by route, failed_logins are calls refused with the key. Money moved by
    refunds is added up. Halflife's own proof call (refused, at or before ignore_failures_until) is not a client."""
    clients: dict[str, dict] = {}
    for r in sorted(rows, key=lambda x: x["ts"]):
        refused = r["status"] == 401
        if refused and ignore_failures_until is not None and r["ts"] <= ignore_failures_until:
            continue
        who = label(r.get("addr"))
        stamp = datetime.fromtimestamp(r["ts"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        c = clients.setdefault(who, {"client": who, "known_service": None if known is None else who in known,
                                     "sessions": 0, "statements": defaultdict(int), "failed_logins": 0,
                                     "first_seen": stamp, "last_seen": stamp})
        c["last_seen"] = stamp
        if refused:
            c["failed_logins"] += 1
            continue
        c["sessions"] += 1
        if c["known_service"] is not True:  # our services' heartbeats are noise
            c["statements"][r["route"]] += 1
            if r.get("amount") is not None:
                c["refunded"] = round(c.get("refunded", 0.0) + float(r["amount"]), 2)
    for c in clients.values():
        c["statements"] = dict(c["statements"])
        if c["known_service"]:
            del c["statements"]
    return list(clients.values())
