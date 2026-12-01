import json, os
from god_hand.events import GodHandEvent, EventKind, Severity
from tests.synth_anomalies import bursty_exits

os.makedirs("demo", exist_ok=True)
evs = [GodHandEvent(kind=EventKind.NESTED_VMCS_CREATE, guest_id="lab-l1", timestamp_ns=1),
       GodHandEvent(kind=EventKind.EPT_UPDATE, guest_id="lab-l1", timestamp_ns=2)]
evs += bursty_exits("lab-l1", 600, t0=10)
evs.append(GodHandEvent(kind=EventKind.KASAN_REPORT, guest_id="lab-l1", severity=Severity.CRITICAL, timestamp_ns=10**6))
open("demo/events.jsonl", "w").write("\n".join(json.dumps(e.to_dict()) for e in evs) + "\n")
print("wrote demo/events.jsonl")
