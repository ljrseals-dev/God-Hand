"""Read-only eBPF loader (BCC). Decodes ring-buffer records into GodHandEvents.
REFERENCE: tracepoint field names vary by kernel; validate on your target host."""
from __future__ import annotations
import logging
import struct
import threading
from typing import Optional
from .events import GodHandEvent, EventKind, Severity
from .telemetry import QueueSource

log = logging.getLogger("god_hand.ebpf")

GH_EVENT_FMT = "<IIQIIII"  # kind, tgid, ts_ns, exit_reason, flags, region, reserved
GH_EVENT_SIZE = struct.calcsize(GH_EVENT_FMT)  # 32, matches struct gh_event

KIND_MAP = {0: EventKind.NESTED_VMCS_CREATE, 1: EventKind.NESTED_VMCS_DESTROY,
            2: EventKind.EPT_UPDATE, 3: EventKind.VM_EXIT,
            4: EventKind.SHADOW_MISMATCH, 5: EventKind.KASAN_REPORT,
            6: EventKind.ORACLE_FLAG}
REGION_MAP = {0: "unknown", 1: "kernel_text", 2: "kvm_module", 3: "vmcs_shadow", 4: "ept_root"}
EXIT_REASONS = {0: "exception_or_nmi", 1: "external_interrupt", 2: "triple_fault",
                10: "cpuid", 12: "hlt", 18: "vmentry_failure", 28: "cr_access",
                30: "io_instruction", 31: "rdmsr", 32: "wrmsr",
                48: "ept_violation", 49: "ept_misconfig", 52: "preemption_timer"}
FLAG_NESTED, FLAG_AUTH, FLAG_ORACLE = 1, 2, 4


class EventDecoder:
    def __init__(self, guest_map: Optional[dict[int, str]] = None) -> None:
        self.guest_map = guest_map or {}

    def decode(self, raw: bytes) -> GodHandEvent:
        if len(raw) < GH_EVENT_SIZE:
            raise ValueError(f"short event: {len(raw)} bytes")
        kind_n, tgid, ts, reason, flags, region, _ = struct.unpack(GH_EVENT_FMT, raw[:GH_EVENT_SIZE])
        kind = KIND_MAP.get(kind_n, EventKind.VM_EXIT)
        sev = (Severity.CRITICAL if kind in (EventKind.KASAN_REPORT, EventKind.ORACLE_FLAG)
               else Severity.WARN if kind in (EventKind.SHADOW_MISMATCH, EventKind.NESTED_VMCS_CREATE)
               else Severity.INFO)
        return GodHandEvent(
            kind=kind, guest_id=self.guest_map.get(tgid, f"qemu-{tgid}"), vcpu_id=None,
            severity=sev, timestamp_ns=ts,
            payload={"exit_reason": EXIT_REASONS.get(reason, f"unknown_{reason}"),
                     "region": REGION_MAP.get(region, "unknown"),
                     "nested_active": bool(flags & FLAG_NESTED),
                     "authorized": bool(flags & FLAG_AUTH),
                     "oracle_flag": "violation" if flags & FLAG_ORACLE else "none"})


class EBPFLoader:
    def __init__(self, bpf_source_path: str, sink: QueueSource, decoder: EventDecoder) -> None:
        self.path, self.sink, self.decoder = bpf_source_path, sink, decoder
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bpf = None

    def start(self) -> None:
        try:
            from bcc import BPF  # type: ignore
        except ImportError as exc:
            raise RuntimeError("bcc is required for the eBPF source (apt install python3-bpfcc)") from exc
        with open(self.path) as f:
            self._bpf = BPF(text=f.read())  # TRACEPOINT_PROBE programs auto-attach

        def cb(_cpu, data, size):
            try:
                self.sink.push(self.decoder.decode(self._raw(data, size)))
            except Exception as exc:
                log.warning("decode error: %s", exc)

        self._bpf["gh_events"].open_ring_buffer(cb)
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    @staticmethod
    def _raw(data, size) -> bytes:
        import ctypes
        return ctypes.string_at(data, size)

    def _pump(self) -> None:
        while not self._stop.is_set():
            try:
                self._bpf.ring_buffer_poll(timeout=200)
            except Exception as exc:
                log.warning("ring poll error: %s", exc)
                self._stop.wait(0.5)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
