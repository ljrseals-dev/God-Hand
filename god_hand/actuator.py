from __future__ import annotations
import logging
import time
from dataclasses import dataclass
from .policy import Action, Decision

log = logging.getLogger("god_hand.actuator")


class Backend:
    """Host control-plane interface. Production wires this to QMP/virsh behind auth."""

    def enhanced_logging(self, gid: str) -> None: ...
    def throttle(self, gid: str, pct: int = 50) -> None: ...
    def snapshot(self, gid: str) -> str: ...
    def freeze(self, gid: str) -> None: ...
    def revoke_nested(self, gid: str) -> None: ...
    def terminate(self, gid: str) -> None: ...


class SimulatedBackend(Backend):
    def __init__(self) -> None:
        self.log: list[tuple[str, str, float]] = []

    def _rec(self, name: str, gid: str) -> None:
        self.log.append((name, gid, time.time()))

    def enhanced_logging(self, gid): self._rec("enhanced_logging", gid)
    def throttle(self, gid, pct=50): self._rec(f"throttle:{pct}", gid)
    def snapshot(self, gid): self._rec("snapshot", gid); return f"snap-{gid}-{int(time.time())}"
    def freeze(self, gid): self._rec("freeze", gid)
    def revoke_nested(self, gid): self._rec("revoke_nested", gid)
    def terminate(self, gid): self._rec("terminate", gid)


@dataclass
class _LadderState:
    last_ts_ns: dict


class ContainmentActuator:
    """Applies a Decision. High-impact actions need approval; ladder dwell
    times stop the same action re-firing on one guest."""

    def __init__(self, backend: Backend, ladder: dict | None = None) -> None:
        self.backend = backend
        self.ladder = ladder or {}
        self._last: dict[tuple[str, str], int] = {}

    def _dwell_ok(self, gid: str, action: Action, now_ns: int) -> bool:
        dwell = 0
        for step in self.ladder.get("steps", []):
            if step["action"] == action.value:
                dwell = int(step.get("dwell_s", 0))
        last = self._last.get((gid, action.value))
        if last is not None and now_ns - last < dwell * 1_000_000_000:
            return False
        self._last[(gid, action.value)] = now_ns
        return True

    def apply(self, gid: str, d: Decision, now_ns: int | None = None) -> bool:
        if d.requires_human and not d.approved:
            log.warning("refusing %s for %s: not approved", d.action.value, gid)
            return False
        if d.action == Action.CONTINUE:
            return True
        if not self._dwell_ok(gid, d.action, now_ns if now_ns is not None else time.time_ns()):
            return False
        a, b = d.action, self.backend
        if a == Action.ENHANCED_LOGGING: b.enhanced_logging(gid)
        elif a == Action.THROTTLE: b.throttle(gid)
        elif a == Action.SNAPSHOT: b.snapshot(gid)
        elif a == Action.FREEZE: b.freeze(gid)
        elif a == Action.REVOKE_NESTED: b.revoke_nested(gid)
        elif a == Action.TERMINATE: b.terminate(gid)
        else: return False
        log.info("applied %s to %s (approved=%s)", a.value, gid, d.approved)
        return True
