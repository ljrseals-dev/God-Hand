from __future__ import annotations
import logging
from .actuator import ContainmentActuator, Backend, SimulatedBackend
from .comparator import EPTShadowComparator
from .detector import NestedHypervisorDetector
from .events import EventKind, GodHandEvent
from .forensics import ForensicRecorder
from .policy import PolicyConfig, PolicyEngine
from .scorer import AnomalyScorer
from .telemetry import TelemetrySource

log = logging.getLogger("god_hand")


class GodHand:
    """Orchestrator: observe -> decide -> act, with every step recorded."""

    def __init__(self, source: TelemetrySource, cfg: PolicyConfig,
                 forensics_path: str, backend: Backend | None = None) -> None:
        self.source = source
        self.detector = NestedHypervisorDetector(cfg.trusted_guests)
        self.comparator = EPTShadowComparator()
        self.scorer = AnomalyScorer(weights=cfg.weights or None,
                                    baseline_exits_per_sec=cfg.baseline_exits_per_sec)
        self.policy = PolicyEngine(cfg)
        self.backend = backend or SimulatedBackend()
        self.actuator = ContainmentActuator(self.backend, ladder=cfg.ladder or None)
        self.forensics = ForensicRecorder(forensics_path)
        self.decisions = []

    def handle(self, ev: GodHandEvent) -> None:
        self.forensics.event(ev)
        derived = self.detector.consume(ev) + self.comparator.consume(ev)
        for alert in derived:
            self.forensics.event(alert)
        for e in [ev] + derived:
            s = self.detector.sessions.get(e.guest_id)
            nested = bool(s and s.is_nested_hypervisor)
            authorized = bool(s and s.authorized)
            score, factors = self.scorer.score(e, nested, authorized)
            if not factors:
                continue
            d = self.policy.decide(e.guest_id, score, factors)
            self.forensics.decision(e.guest_id, d)
            self.decisions.append((e.guest_id, d))
            self.actuator.apply(e.guest_id, d, now_ns=e.timestamp_ns)

    def run(self) -> None:
        self.source.start()
        try:
            for ev in self.source.events():
                self.handle(ev)
        finally:
            self.source.stop()
