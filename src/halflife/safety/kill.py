"""Kill switch: one action stops everything mid-run.

Every tool call and every model request runs as a tracked asyncio task. stop() cancels them all
(pending calls are cancelled, not finished), and from then on the policy denies every action.
"""
import asyncio


class KillSwitch:
    def __init__(self):
        self.stopped = asyncio.Event()
        self.reason = ""
        self._tasks: set[asyncio.Task] = set()

    @property
    def killed(self) -> bool:
        return self.stopped.is_set()

    async def run(self, coro):
        """Run coro as a cancellable task; raises CancelledError if the switch is pulled."""
        if self.killed:
            coro.close()
            raise asyncio.CancelledError("kill switch is engaged")
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        try:
            return await task
        finally:
            self._tasks.discard(task)

    def stop(self, reason: str = "operator pressed STOP") -> int:
        """Engage the switch; returns how many in-flight tasks were cancelled."""
        self.reason = reason
        self.stopped.set()
        pending = [t for t in self._tasks if not t.done()]
        for t in pending:
            t.cancel()
        return len(pending)
