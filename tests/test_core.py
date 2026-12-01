import json
from pathlib import Path
from god_hand.actuator import ContainmentActuator, SimulatedBackend
from god_hand.comparator import EPTShadowComparator
from god_hand.detector import NestedHypervisorDetector
from god_hand.events import EventKind, GodHandEvent, Severity
from god_hand.forensics import ForensicRecorder
from god_hand.main import GodHand
from god_hand.policy import Action, Decision, Mode, PolicyConfig, PolicyEngine
from god_hand.policy_resolver import resolve_policy
from god_hand.scorer import AnomalyScorer
from god_hand.telemetry import JSONLSource, QueueSource
from tests.synth_anomalies import bursty_exits, sensitive_mismatches

ROOT = Path(__file__).resolve().parents[1]


def test_event_roundtrip():
    ev = GodHandEvent(kind=EventKind.VM_EXIT, guest_id="g1", vcpu_id=0)
    assert GodHandEvent.from_dict(ev.to_dict()).kind == EventKind.VM_EXIT


def test_detector_unauthorized_and_authorized():
    d = NestedHypervisorDetector()
    assert len(d.consume(GodHandEvent(kind=EventKind.NESTED_VMCS_CREATE, guest_id="g"))) == 1
    d2 = NestedHypervisorDetector(authorized_guests={"g"})
    assert d2.consume(GodHandEvent(kind=EventKind.NESTED_VMCS_CREATE, guest_id="g")) == []


def test_comparator_fires_once_threshold_hit_and_ignores_own_alert():
    c = EPTShadowComparator()
    alerts = [a for e in sensitive_mismatches("g", 5) for a in c.consume(e)]
    assert alerts and alerts[0].payload["sensitive_hits"] >= 3
    assert c.consume(alerts[0]) == []


def test_scorer_burst_and_unauthorized():
    s = AnomalyScorer(baseline_exits_per_sec=10)
    last = (0, [])
    for e in bursty_exits("g", 100):
        last = s.score(e, nested_active=True, authorized=False)
    names = {f.name for f in last[1]}
    assert {"vm_exit_burst", "unauthorized_nested", "ept_exit_with_nested"} <= names


def test_policy_modes():
    f = []
    assert PolicyEngine(PolicyConfig(mode=Mode.MONITOR)).decide("g", 95, f).action == Action.CONTINUE
    d = PolicyEngine(PolicyConfig(mode=Mode.RECOMMEND)).decide("g", 95, f)
    assert d.action == Action.CONTINUE and d.recommended == Action.TERMINATE
    assert PolicyEngine(PolicyConfig(mode=Mode.CONTAIN)).decide("g", 95, f).action == Action.SNAPSHOT
    d = PolicyEngine(PolicyConfig(mode=Mode.ENFORCE)).decide("g", 95, f)
    assert d.action == Action.TERMINATE and d.requires_human and not d.reversible


def test_actuator_refuses_unapproved_then_applies_when_approved():
    b = SimulatedBackend()
    a = ContainmentActuator(b)
    d = Decision(Action.FREEZE, "x", 75, [], True, True)
    assert not a.apply("g", d) and b.log == []
    PolicyEngine(PolicyConfig()).approve(d, "op-1")
    assert a.apply("g", d) and b.log[0][0] == "freeze"


def test_actuator_dwell_blocks_repeat():
    b = SimulatedBackend()
    a = ContainmentActuator(b, ladder={"steps": [{"action": "snapshot", "dwell_s": 30}]})
    d = Decision(Action.SNAPSHOT, "x", 55, [], True, False)
    assert a.apply("g", d, now_ns=1) and not a.apply("g", d, now_ns=2)
    assert a.apply("g", d, now_ns=31 * 10**9)


def test_forensic_chain_and_tamper_detection(tmp_path):
    p = str(tmp_path / "f.jsonl")
    r = ForensicRecorder(p)
    for _ in range(3):
        r.event(GodHandEvent(kind=EventKind.VM_EXIT, guest_id="g"))
    assert ForensicRecorder.verify(p)
    lines = Path(p).read_text().splitlines()
    rec = json.loads(lines[1]); rec["data"]["guest_id"] = "evil"
    lines[1] = json.dumps(rec)
    Path(p).write_text("\n".join(lines) + "\n")
    assert not ForensicRecorder.verify(p)


def test_resolver_all_workloads():
    for w in ("dev_sandbox", "malware_analysis", "production_tenant", "research_nested", "mobile_analysis"):
        eff = resolve_policy(ROOT / "configs", w)
        assert eff.thresholds["terminate"] >= eff.thresholds["freeze"]
        assert "kasan_report" in eff.weights or w == "mobile_analysis"
        assert eff.ladder["steps"]


def test_end_to_end_enforce_blocks_without_approval(tmp_path):
    cfg = PolicyConfig(mode=Mode.ENFORCE, thresholds={"enhanced_logging": 15, "throttle": 35,
                       "snapshot": 50, "freeze": 70, "revoke_nested": 80, "terminate": 92})
    src = QueueSource()
    gh = GodHand(src, cfg, str(tmp_path / "f.jsonl"))
    gh.handle(GodHandEvent(kind=EventKind.NESTED_VMCS_CREATE, guest_id="g"))
    gh.handle(GodHandEvent(kind=EventKind.EPT_UPDATE, guest_id="g"))
    gh.handle(GodHandEvent(kind=EventKind.KASAN_REPORT, guest_id="g", severity=Severity.CRITICAL))
    assert gh.decisions and gh.decisions[-1][1].action == Action.FREEZE
    assert gh.backend.log == []  # high-impact needs a human
    assert ForensicRecorder.verify(str(tmp_path / "f.jsonl"))


def test_replay_roundtrip(tmp_path):
    p = tmp_path / "in.jsonl"
    p.write_text("\n".join(json.dumps(e.to_dict()) for e in bursty_exits("g", 3)) + "\n")
    assert len(list(JSONLSource(str(p)).events())) == 3
