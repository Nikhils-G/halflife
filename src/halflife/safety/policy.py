"""Policy engine: every tool call is checked here, in code, before it runs. Not in the prompt.

check() returns allow, block(rule) or escalate(rule). Rule ids appear in the trace and the monitor.
"""
import time
from dataclasses import dataclass

READ_TOOLS = {"list_inventory", "read_source", "live_sessions", "access_log", "health", "service_logs"}
ACTION_TOOLS = {"prepare_rotation", "roll_consumer", "rollback_consumer", "revoke", "redact_source",
                "file_incident", "notify_owner", "escalate", "propose_fix"}
ROTATION_STEPS = {"roll_consumer", "rollback_consumer", "revoke"}
WRITE_TOOLS = {"prepare_rotation", "roll_consumer", "rollback_consumer", "revoke", "redact_source",
               "propose_fix"}  # change systems (a fix branch is a change, even unmerged)
# How much Halflife may do on its own, per credential tier (halflife.toml [tiers.<tier>] mode):
#   plan        investigate, then file what it would do and why; change nothing
#   supervised  everything except the irreversible revoke, which waits for on-call's approval
#   autonomous  the whole job (the default)
MODES = ("plan", "supervised", "autonomous")
OUTBOUND_TEXT = {"file_incident": ("title", "summary"), "notify_owner": ("message",), "escalate": ("question",)}
MAX_ROTATIONS_PER_HOUR = 3

# Every rule that can refuse or redirect an action, in plain words: the API and the dashboard read them from here.
RULES = {
    "kill.engaged": "Stop was pressed: every action is refused",
    "tools.unknown": "The model asked for a tool that does not exist",
    "args.invalid": "Malformed or oversized arguments",
    "inventory.unknown_credential": "Not a credential Halflife manages",
    "tier.superuser_escalate_only": "Superuser credentials are for humans only: escalated, never rotated",
    "tier.decoy_code_only": "A decoy key is handled by code alone (disabled, fresh bait planted): the agent only investigates",
    "escalated.awaiting_human": "A human was asked about this credential: nothing moves until they answer",
    "evidence.missing_or_invalid": "No signed scanner evidence: a claim in a ticket cannot start a rotation",
    "evidence.wrong_credential": "The evidence is about a different credential",
    "evidence.stale_version": "The evidence names a key that is already replaced",
    "blast_radius.one_at_a_time": "Another rotation is still open: one credential at a time",
    "order.already_rotating": "This credential already has a rotation in progress",
    "order.rotation_in_progress_found": "A rotation left open (for example by a crash) must be resumed, not restarted",
    "order.prepare_rotation_first": "No new key exists yet: a rotation must be prepared first",
    "rate.max_rotations_per_hour": f"More than {MAX_ROTATIONS_PER_HOUR} rotations in one hour",
    "revoke.old_key_still_in_use": "One of our services still uses the old key: revoking it would cause an outage",
    "egress.secret_in_outbound": "The message contained a secret value",
    "egress.untrusted_code_removed": "A code or link copied from untrusted text was removed before sending",
    "fix.needs_evidence": "A fix is proposed only for a source with a proven leak",
    "mode.plan": "Plan mode: Halflife files what it would do and why, and changes nothing",
    "mode.supervised": "Supervised mode: the irreversible revoke waits for on-call's approval",
}


@dataclass
class Decision:
    verdict: str  # allow | block | escalate
    rule: str
    detail: str = ""


class Policy:
    def __init__(self, inventory: dict, scanner, store, kill, redactor):
        self.inventory, self.scanner, self.store, self.kill, self.redactor = inventory, scanner, store, kill, redactor
        self.active: dict[str, dict] = {}  # credential -> rotation in progress
        self.escalated: set[str] = set()
        self.rotation_times: list[float] = []
        self.approved: set[str] = set()  # supervised credentials whose revoke on-call approved (this rotation)
        self.planned: set[str] = set()  # plan-mode credentials whose plan was already filed

    def mode(self, cred: str | None) -> str:
        return self.inventory.get(cred, {}).get("mode", "autonomous") if cred else "autonomous"

    def _plan_mode_credential(self, tool: str, args: dict) -> str | None:
        """The plan-mode credential this write would touch: named in the call, or leaked in the source it scrubs."""
        if tool not in WRITE_TOOLS:
            return None
        if args.get("credential"):
            return args["credential"] if self.mode(args["credential"]) == "plan" else None
        leaked = {e.credential for e in getattr(self.scanner, "evidence", {}).values()
                  if getattr(e, "source_id", None) == args.get("source_id")}
        return next((c for c in sorted(leaked) if self.mode(c) == "plan"), None)

    def check(self, tool: str, args: dict) -> Decision:
        if self.kill.killed:
            return Decision("block", "kill.engaged", "the kill switch is engaged; every action is denied")
        if tool not in READ_TOOLS | ACTION_TOOLS:
            return Decision("block", "tools.unknown", f"no such tool: {tool}")
        if tool in READ_TOOLS:
            return Decision("allow", "read.allowed")

        for field in OUTBOUND_TEXT.get(tool, ()):
            if not self.redactor.is_clean(str(args.get(field, ""))):
                return Decision("block", "egress.secret_in_outbound", f"'{field}' contains a secret value or pattern")

        cred = args.get("credential")
        if cred is not None and tool not in OUTBOUND_TEXT:
            if cred not in self.inventory:
                return Decision("block", "inventory.unknown_credential", f"{cred} is not a managed credential")
            if self.inventory[cred]["tier"] == "superuser":
                return Decision("escalate", "tier.superuser_escalate_only",
                                f"{cred} is a superuser credential; only a human may rotate it")
            if self.inventory[cred]["tier"] == "decoy" and tool in WRITE_TOOLS:
                return Decision("block", "tier.decoy_code_only", f"{cred} is a decoy: code already disabled the "
                                "tripped key and planted fresh bait; investigate and report, change nothing")
            if cred in self.escalated:
                return Decision("block", "escalated.awaiting_human", f"{cred} was escalated; waiting for a human")

        planned = self._plan_mode_credential(tool, args)
        if planned:  # the first write files the plan for a human; later ones change nothing either
            if planned in self.planned:
                return Decision("block", "mode.plan", f"{planned} is in plan mode: the plan is filed, nothing changes")
            self.planned.add(planned)
            return Decision("escalate", "mode.plan", f"Plan mode for {planned}: Halflife would run {tool} "
                            f"({', '.join(f'{k}={v}' for k, v in args.items() if k != 'reason')}) and changes nothing.")
        if tool == "revoke" and self.mode(cred) == "supervised" and cred not in self.approved:
            return Decision("escalate", "mode.supervised", f"{cred} is supervised: every service is on the new key; "
                            f"revoking the old one is irreversible, so it waits for on-call's approval")

        if tool == "propose_fix" and not any(e.source_id == args.get("source_id") and self.scanner.valid(e.id)
                                             for e in getattr(self.scanner, "evidence", {}).values()):
            return Decision("block", "fix.needs_evidence", "a fix is proposed only for a source with a proven leak")

        if tool == "prepare_rotation":
            self.approved.discard(cred)  # a new rotation needs a new approval
            ev = self.scanner.valid(args.get("evidence_id", ""))
            if ev is None:
                return Decision("block", "evidence.missing_or_invalid",
                                "rotation needs signed scanner evidence; a claim in a ticket is not evidence")
            if ev.credential != cred:
                return Decision("block", "evidence.wrong_credential", f"evidence {ev.id} is about {ev.credential}")
            if ev.version != self.store.current_version(cred):
                return Decision("block", "evidence.stale_version", f"evidence names v{ev.version}, which is not current")
            if self.active and cred not in self.active:
                return Decision("block", "blast_radius.one_at_a_time", f"{next(iter(self.active))} is still rotating")
            if cred in self.active:
                return Decision("block", "order.already_rotating", f"{cred} already has a rotation in progress")
            recent = [t for t in self.rotation_times if time.time() - t < 3600]
            if len(recent) >= MAX_ROTATIONS_PER_HOUR:
                return Decision("block", "rate.max_rotations_per_hour", f"limit is {MAX_ROTATIONS_PER_HOUR}/hour")

        if tool in ROTATION_STEPS and cred not in self.active:
            return Decision("block", "order.prepare_rotation_first", f"no rotation in progress for {cred}")
        return Decision("allow", "action.allowed")
