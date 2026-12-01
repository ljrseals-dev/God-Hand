"""Benign synthetic event generators for lab tuning. No exploit logic."""
from god_hand.events import GodHandEvent, EventKind

def bursty_exits(guest_id, n=500, t0=1_000_000_000_000):
    return [GodHandEvent(kind=EventKind.VM_EXIT, guest_id=guest_id, vcpu_id=0,
                         timestamp_ns=t0 + i * 1000,
                         payload={"exit_reason": "ept_violation"}) for i in range(n)]

def sensitive_mismatches(guest_id, n=5, t0=1_000_000_000_000):
    return [GodHandEvent(kind=EventKind.SHADOW_MISMATCH, guest_id=guest_id,
                         timestamp_ns=t0 + i * 10_000,
                         payload={"region": "kernel_text"}) for i in range(n)]
