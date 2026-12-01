from pathlib import Path
from god_hand.bridge.mobile_bridge import SpectrometryMobileBridge
from god_hand.events import EventKind

ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "god_hand" / "bridge" / "reference_mobile_parser.py"


def bridge():
    return SpectrometryMobileBridge(str(PARSER), guest_id="lab-1")


def test_fixture_lines():
    b = bridge()
    kinds = []
    for line in (ROOT / "tests/fixtures/mock_mobile_logs.txt").read_text().splitlines():
        kinds += [e.kind for e in b.process_line(line)]
    assert kinds == [EventKind.MOBILE_IMSI_PAGING, EventKind.MOBILE_DOWNGRADE, EventKind.MOBILE_SMS_ANOMALY]


def test_benign_and_garbage():
    b = bridge()
    assert b.process_line('{"type":"paging","tmsi":"0x1"}') == []
    assert b.process_line("not json") == []


def test_rssi_jump_and_cell_churn():
    b = bridge()
    b.process_line('{"type":"x","rssi":-110}')
    assert b.process_line('{"type":"x","rssi":-40}')[0].kind == EventKind.MOBILE_RSSI_ANOMALY
    b = bridge()
    out = []
    for i in range(5):
        out += b.process_line('{"type":"cell","timestamp":%d,"cell_id":"c%d","rssi":-70}' % (i, i))
    assert out and out[-1].kind == EventKind.MOBILE_CELL_CHANGE


def test_bad_parser_output_rejected(tmp_path):
    p = tmp_path / "p.py"
    p.write_text("class MobileParser:\n    def parse_line(self, l):\n        return {'event_kind':'EVIL','risk_score':9999}\n")
    assert SpectrometryMobileBridge(str(p), "g").process_line("x") == []
    p.write_text("class MobileParser:\n    def parse_line(self, l):\n        return {'event_kind':'MOBILE_DOWNGRADE','risk_score':9999}\n")
    assert SpectrometryMobileBridge(str(p), "g").process_line("x")[0].payload["risk_score"] == 100
