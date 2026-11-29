"""halflife.toml: what Halflife manages and how to reach it. The bundled file describes the sandbox company.

Point HALFLIFE_CONFIG at another file to connect your own systems (docs/CONNECT.md).
"""
import os
import tomllib
from pathlib import Path

PATH = Path(os.environ.get("HALFLIFE_CONFIG") or Path(__file__).resolve().parents[2] / "halflife.toml")
CONFIG = tomllib.loads(PATH.read_text())

ENGINES = CONFIG.get("engines", {})
# credential -> (engine, (identity a, identity b)), for the ones Halflife rotates
CREDENTIALS = {name: (c["engine"], tuple(c["identities"]))
               for name, c in CONFIG.get("credentials", {}).items() if c.get("engine")}
# how much Halflife may do alone, per tier: plan | supervised | autonomous (safety/policy.py MODES)
TIER_MODES = {tier: t.get("mode", "autonomous") for tier, t in CONFIG.get("tiers", {}).items()}
for _tier, _mode in TIER_MODES.items():
    if _mode not in ("plan", "supervised", "autonomous"):  # a typo must not silently mean "autonomous"
        raise SystemExit(f"{PATH}: tiers.{_tier}.mode is {_mode!r}; use plan, supervised or autonomous")
# a rotation every N days per tier, ordered by the watcher (none unless a tier sets rotate_every_days)
TIER_ROTATE_DAYS = {tier: float(t["rotate_every_days"]) for tier, t in CONFIG.get("tiers", {}).items()
                    if t.get("rotate_every_days")}
# what the company *thinks* it has: tier, owner, consumers on record (Halflife checks live who really connects)
INVENTORY = {name: {"tier": c.get("tier", "app"), "owner": c.get("owner", "security-team"),
                    "consumers": list(c.get("consumers_on_record", [])),
                    "mode": TIER_MODES.get(c.get("tier", "app"), "autonomous")}
             for name, c in CONFIG.get("credentials", {}).items()}
SERVICES = {name: s["url"].rstrip("/") for name, s in CONFIG.get("services", {}).items()}  # service -> base URL
SERVICE_USES = {name: list(s.get("uses", [])) for name, s in CONFIG.get("services", {}).items()}
# network address -> service, when the config lists them (a real fleet); otherwise the sandbox asks Docker
FIXED_ADDRS = {addr: name for name, s in CONFIG.get("services", {}).items() for addr in s.get("addresses", [])}
