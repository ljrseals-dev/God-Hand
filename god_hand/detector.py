from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List
from .events import GodHandEvent, EventKind, Severity


@dataclass
class NestedSession:
    guest_id: str
    vmcs_creates: int = 0
    ept_updates: int = 0
    l2_emitted: bool = False
    first_seen_ns: int = 0
    last_seen_ns: int = 0
    authorized: bool = False
    events: List[str] = field(default_factory=list)

    @property
    def is_nested_hypervisor(self) -> bool:
        return self.vmcs_creates > 0 and self.ept_updates > 0


class NestedHypervisorDetector:
    """Reports nested-hypervisor lifecycle. Intent-neutral by design."""

    def __init__(self, authorized_guests: set[str] | None = None) -> None:
        self.sessions: Dict[str, NestedSession] = {}
        self.authorized = authorized_guests or set()

    def consume(self, ev: GodHandEvent) -> list[GodHandEvent]:
        out: list[GodHandEvent] = []
        s = self.sessions.get(ev.guest_id)
        if ev.kind == EventKind.NESTED_VMCS_CREATE:
            if s is None:
                s = NestedSession(guest_id=ev.guest_id,
                                  first_seen_ns=ev.timestamp_ns,
                                  authorized=ev.guest_id in self.authorized)
                self.sessions[ev.guest_id] = s
            s.vmcs_creates += 1
            s.last_seen_ns = ev.timestamp_ns
            s.events.append(ev.event_id)
            if not s.authorized and s.vmcs_creates == 1:
                out.append(GodHandEvent(
                    kind=EventKind.NESTED_VMCS_CREATE, guest_id=ev.guest_id,
                    vcpu_id=ev.vcpu_id, severity=Severity.WARN,
                    payload={"reason": "unauthorized_nested_vmcs"}))
        elif ev.kind == EventKind.EPT_UPDATE and s is not None:
            s.ept_updates += 1
            s.last_seen_ns = ev.timestamp_ns
            s.events.append(ev.event_id)
            if ev.payload.get("l2_emitted"):
                s.l2_emitted = True
        return out
