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
# what the company *thinks* it has: tier, owner, consumers on record (Halflife checks live who really connects)
INVENTORY = {name: {"tier": c.get("tier", "app"), "owner": c.get("owner", "security-team"),
                    "consumers": list(c.get("consumers_on_record", []))}
             for name, c in CONFIG.get("credentials", {}).items()}
SERVICES = {name: s["url"].rstrip("/") for name, s in CONFIG.get("services", {}).items()}  # service -> base URL
SERVICE_USES = {name: list(s.get("uses", [])) for name, s in CONFIG.get("services", {}).items()}
# network address -> service, when the config lists them (a real fleet); otherwise the sandbox asks Docker
FIXED_ADDRS = {addr: name for name, s in CONFIG.get("services", {}).items() for addr in s.get("addresses", [])}
