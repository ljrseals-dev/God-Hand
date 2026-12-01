from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from .scorer import Factor


class Mode(str, Enum):
    MONITOR = "monitor"
    RECOMMEND = "recommend"
    CONTAIN = "contain"
    ENFORCE = "enforce"


class Action(str, Enum):
    CONTINUE = "continue_monitoring"
    ENHANCED_LOGGING = "enhanced_logging"
    THROTTLE = "throttle"
    SNAPSHOT = "snapshot"
    FREEZE = "freeze"
    REVOKE_NESTED = "revoke_nested"
    TERMINATE = "terminate"


HIGH_IMPACT = {Action.FREEZE, Action.REVOKE_NESTED, Action.TERMINATE}


@dataclass
class Decision:
    action: Action
    reason: str
    score: int
    factors: list[Factor]
    reversible: bool
    requires_human: bool
    recommended: Action = Action.CONTINUE
    approved: bool = False
    approver: Optional[str] = None


@dataclass
class PolicyConfig:
    mode: Mode = Mode.MONITOR
    thresholds: dict = field(default_factory=lambda: {
        "enhanced_logging": 15, "throttle": 35, "snapshot": 50,
        "freeze": 70, "revoke_nested": 80, "terminate": 92})
    weights: dict = field(default_factory=dict)
    ladder: dict = field(default_factory=dict)
    trusted_guests: set = field(default_factory=set)
    baseline_exits_per_sec: int = 50_000


class PolicyEngine:
    """Deterministic and auditable: same inputs always give the same Decision."""

    def __init__(self, cfg: PolicyConfig) -> None:
        self.cfg = cfg

    def _target(self, score: int) -> Action:
        t = self.cfg.thresholds
        for name, act in (("terminate", Action.TERMINATE),
                          ("revoke_nested", Action.REVOKE_NESTED),
                          ("freeze", Action.FREEZE),
                          ("snapshot", Action.SNAPSHOT),
                          ("throttle", Action.THROTTLE),
                          ("enhanced_logging", Action.ENHANCED_LOGGING)):
            if score >= t[name]:
                return act
        return Action.CONTINUE

    def decide(self, guest_id: str, score: int, factors: list[Factor]) -> Decision:
        want = self._target(score)
        m = self.cfg.mode
        if m in (Mode.MONITOR, Mode.RECOMMEND):
            eff = Action.CONTINUE
        elif m == Mode.CONTAIN:
            eff = Action.SNAPSHOT if want in HIGH_IMPACT else want
        else:
            eff = want
        return Decision(
            action=eff, reason=",".join(f.name for f in factors) or "no_factors",
            score=score, factors=factors, reversible=eff != Action.TERMINATE,
            requires_human=eff in HIGH_IMPACT, recommended=want)

    def approve(self, d: Decision, approver: str) -> Decision:
        if d.requires_human and approver:
            d.approved, d.approver = True, approver
        return d
