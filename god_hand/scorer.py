from __future__ import annotations
from collections import defaultdict, deque
from dataclasses import dataclass
from .events import GodHandEvent, EventKind

DEFAULT_WEIGHTS = {
    "vm_exit_burst": 20, "vm_exit_elevated": 10, "ept_exit_with_nested": 20,
    "unauthorized_nested": 50, "oracle_flag": 40, "kasan_report": 70,
    "repeated_sensitive_mismatch": 30, "telemetry_loss": 20,
    "mobile_imsi_paging": 80, "mobile_downgrade": 60,
    "mobile_sms_anomaly": 50, "mobile_cell_change": 40,
    "mobile_rssi_anomaly": 30,
}


@dataclass
class Factor:
    name: str
    weight: int
    detail: str


class AnomalyScorer:
    """Explainable 0-100 scorer. Every point is attributed to a Factor."""

    def __init__(self, weights: dict[str, int] | None = None,
                 window_ns: int = 1_000_000_000,
                 baseline_exits_per_sec: int = 50_000) -> None:
        self.weights = {**DEFAULT_WEIGHTS, **(weights or {})}
        self.window_ns = window_ns
        self.baseline = baseline_exits_per_sec
        self._exit_times: dict[str, deque] = defaultdict(deque)

    def _rate(self, gid: str, now: int) -> int:
        q = self._exit_times[gid]
        q.append(now)
        while q and now - q[0] > self.window_ns:
            q.popleft()
        return len(q)

    def _w(self, name: str) -> int:
        return int(self.weights.get(name, 0))

    def score(self, ev: GodHandEvent, nested_active: bool = False,
              authorized: bool = False) -> tuple[int, list[Factor]]:
        f: list[Factor] = []
        k = ev.kind
        if k == EventKind.VM_EXIT:
            rate = self._rate(ev.guest_id, ev.timestamp_ns)
            if rate > self.baseline * 4:
                f.append(Factor("vm_exit_burst", self._w("vm_exit_burst"),
                                f"{rate}/s > 4x baseline"))
            elif rate > self.baseline * 2:
                f.append(Factor("vm_exit_elevated", self._w("vm_exit_elevated"),
                                f"{rate}/s > 2x baseline"))
            if ev.payload.get("exit_reason") in ("ept_violation", "ept_misconfig") and nested_active:
                f.append(Factor("ept_exit_with_nested", self._w("ept_exit_with_nested"),
                                "EPT exit while nested active"))
            if nested_active and not authorized:
                f.append(Factor("unauthorized_nested", self._w("unauthorized_nested"),
                                "nested active without authorization"))
            if ev.payload.get("oracle_flag") in ("violation", "unexpected"):
                f.append(Factor("oracle_flag", self._w("oracle_flag"),
                                "oracle reports unexpected transition"))
        elif k == EventKind.KASAN_REPORT:
            f.append(Factor("kasan_report", self._w("kasan_report"), "KASAN report"))
        elif k == EventKind.ORACLE_FLAG:
            f.append(Factor("oracle_flag", self._w("oracle_flag"), "oracle flag raised"))
        elif k == EventKind.SHADOW_MISMATCH and \
                ev.payload.get("reason") == "repeated_sensitive_mismatch":
            f.append(Factor("repeated_sensitive_mismatch",
                            self._w("repeated_sensitive_mismatch"),
                            f"{ev.payload.get('sensitive_hits')} sensitive hits"))
        elif k == EventKind.GUEST_CTX and ev.payload.get("reason") == "telemetry_overflow":
            f.append(Factor("telemetry_loss", self._w("telemetry_loss"),
                            "telemetry overflow"))
        elif k.value.startswith("mobile_"):
            base = self._w(k.value)
            reported = int(ev.payload.get("risk_score", base) or 0)
            f.append(Factor(k.value, min(base, max(reported, 0)) if reported else base,
                            str(ev.payload.get("details", {}).get("reason", ""))))
        return min(100, sum(x.weight for x in f)), f
