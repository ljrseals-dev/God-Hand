from __future__ import annotations
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from time import time_ns
from typing import Any, Dict, Optional


class EventKind(str, Enum):
    NESTED_VMCS_CREATE = "nested_vmcs_create"
    NESTED_VMCS_DESTROY = "nested_vmcs_destroy"
    EPT_UPDATE = "ept_update"
    VM_EXIT = "vm_exit"
    SHADOW_MISMATCH = "shadow_mismatch"
    KASAN_REPORT = "kasan_report"
    ORACLE_FLAG = "oracle_flag"
    GUEST_CTX = "guest_ctx"
    MOBILE_IMSI_PAGING = "mobile_imsi_paging"
    MOBILE_DOWNGRADE = "mobile_downgrade"
    MOBILE_SMS_ANOMALY = "mobile_sms_anomaly"
    MOBILE_CELL_CHANGE = "mobile_cell_change"
    MOBILE_RSSI_ANOMALY = "mobile_rssi_anomaly"


class Severity(str, Enum):
    INFO = "info"
    NOTICE = "notice"
    WARN = "warn"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class GodHandEvent:
    kind: EventKind
    guest_id: str
    vcpu_id: Optional[int] = None
    severity: Severity = Severity.INFO
    timestamp_ns: int = field(default_factory=time_ns)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    payload: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "GodHandEvent":
        return cls(
            kind=EventKind(raw["kind"]),
            guest_id=raw["guest_id"],
            vcpu_id=raw.get("vcpu_id"),
            severity=Severity(raw.get("severity", "info")),
            timestamp_ns=raw.get("timestamp_ns", time_ns()),
            event_id=raw.get("event_id") or str(uuid.uuid4()),
            payload=raw.get("payload", {}),
        )
