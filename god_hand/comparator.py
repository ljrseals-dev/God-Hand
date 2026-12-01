from __future__ import annotations
from collections import defaultdict, deque
from .events import GodHandEvent, EventKind, Severity

SENSITIVE_REGIONS = {"kernel_text", "kvm_module", "vmcs_shadow", "ept_root"}


class EPTShadowComparator:
    """Classifies shadow-EPT mismatch events inside a sliding time window."""

    def __init__(self, window_ns: int = 5_000_000_000, hit_threshold: int = 3) -> None:
        self.window_ns = window_ns
        self.hit_threshold = hit_threshold
        self._hits: dict[str, deque] = defaultdict(deque)
        self._all: dict[str, deque] = defaultdict(deque)

    def _trim(self, q: deque, now: int) -> None:
        while q and now - q[0] > self.window_ns:
            q.popleft()

    def consume(self, ev: GodHandEvent) -> list[GodHandEvent]:
        if ev.kind != EventKind.SHADOW_MISMATCH:
            return []
        if ev.payload.get("reason") == "repeated_sensitive_mismatch":
            return []  # our own alert; never re-count
        now = ev.timestamp_ns
        allq, hitq = self._all[ev.guest_id], self._hits[ev.guest_id]
        allq.append(now)
        region = ev.payload.get("region", "")
        if region in SENSITIVE_REGIONS:
            hitq.append(now)
        self._trim(allq, now)
        self._trim(hitq, now)
        if len(hitq) >= self.hit_threshold:
            return [GodHandEvent(
                kind=EventKind.SHADOW_MISMATCH, guest_id=ev.guest_id,
                vcpu_id=ev.vcpu_id, severity=Severity.HIGH,
                timestamp_ns=now,
                payload={"reason": "repeated_sensitive_mismatch",
                         "region": region, "window_count": len(allq),
                         "sensitive_hits": len(hitq)})]
        return []
