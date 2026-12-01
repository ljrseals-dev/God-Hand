"""Reference MobileParser (stdlib only). Detection only: flags indicators of
false base stations, downgrade attacks and malformed-SMS fuzzing in lab logs.
Spectrometry can regenerate an equivalent module from goals/goal_mobile_parser.md."""
from __future__ import annotations
import json
from collections import deque


def _d(**kw):
    base = {"imsi": None, "tmsi": None, "cell_id": None, "rssi": None,
            "rat": "unknown", "sms_length": None, "reason": ""}
    base.update(kw)
    return base


class MobileParser:
    def __init__(self) -> None:
        self.last_rat = None
        self.last_rssi = None
        self.cell_changes: deque = deque()
        self.last_cell = None

    def parse_line(self, raw_log_line: str):
        try:
            d = json.loads(raw_log_line)
        except (ValueError, TypeError):
            return None
        if not isinstance(d, dict):
            return None
        t = d.get("type")
        ts = d.get("timestamp", 0)
        rssi = d.get("rssi")
        out = None

        if t == "paging" and d.get("imsi"):
            out = ("MOBILE_IMSI_PAGING", "high", 80,
                   _d(imsi=d["imsi"], cell_id=d.get("cell_id"), rssi=rssi,
                      reason="paging request carried IMSI instead of TMSI"))
        elif t == "rat_change":
            frm, to = d.get("from"), d.get("to")
            if frm in ("5G", "4G") and to == "2G":
                out = ("MOBILE_DOWNGRADE", "warn", 60,
                       _d(rat="2G", reason=f"RAT dropped {frm} -> 2G"))
        elif t == "sms":
            length = int(d.get("length", 0) or 0)
            payload = str(d.get("payload", "")).lower()
            reasons = []
            if length > 140:
                reasons.append("PDU over 140 bytes")
            if "06050404" in payload:
                reasons.append("WAP Push header")
            if d.get("udh_malformed"):
                reasons.append("malformed UDH")
            if reasons:
                out = ("MOBILE_SMS_ANOMALY", "warn", 50,
                       _d(sms_length=length, reason="; ".join(reasons)))
        if out is None and t == "cell":
            cid = d.get("cell_id")
            if cid is not None and cid != self.last_cell:
                self.cell_changes.append(ts)
                self.last_cell = cid
            while self.cell_changes and ts - self.cell_changes[0] > 10:
                self.cell_changes.popleft()
            if len(self.cell_changes) > 3:
                out = ("MOBILE_CELL_CHANGE", "warn", 40,
                       _d(cell_id=cid, rssi=rssi,
                          reason=">3 cell changes in 10 s"))
        if out is None and isinstance(rssi, (int, float)):
            if self.last_rssi is not None and self.last_rssi < -100 and rssi > -50:
                out = ("MOBILE_RSSI_ANOMALY", "warn", 30,
                       _d(rssi=float(rssi), reason="RSSI jumped from < -100 to > -50 dBm"))
        if isinstance(rssi, (int, float)):
            self.last_rssi = rssi
        if out is None:
            return None
        kind, sev, risk, details = out
        return {"event_kind": kind, "severity": sev, "risk_score": risk, "details": details}


if __name__ == "__main__":
    p = MobileParser()
    assert p.parse_line('{"type":"paging","tmsi":"0x1"}') is None
    assert p.parse_line('{"type":"paging","imsi":"310150123456789"}')["event_kind"] == "MOBILE_IMSI_PAGING"
    assert p.parse_line('{"type":"rat_change","from":"5G","to":"2G"}')["event_kind"] == "MOBILE_DOWNGRADE"
    print("self-test ok")
