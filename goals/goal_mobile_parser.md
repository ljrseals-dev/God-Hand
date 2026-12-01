# Goal: Mobile Telemetry Parser for God Hand

Build `mobile_parser.py` with class `MobileParser` and `parse_line(self, raw_log_line: str) -> dict | None`.
Input: simulated mobile network logs as JSON lines. Detection only; no network access.

Output when anomalous:
`{"event_kind": MOBILE_IMSI_PAGING|MOBILE_DOWNGRADE|MOBILE_SMS_ANOMALY|MOBILE_CELL_CHANGE|MOBILE_RSSI_ANOMALY,
  "severity": info|warn|high|critical, "risk_score": 0-100,
  "details": {imsi, tmsi, cell_id, rssi, rat, sms_length, reason}}`
Return `None` for benign or unparseable lines.

Rules
1. IMSI paging: paging request with IMSI instead of TMSI.
2. Downgrade: RAT drops 5G/4G to 2G, or 5G capability IE stripped.
3. SMS anomaly: PDU > 140 bytes, WAP Push header 06 05 04 04, malformed UDH.
4. Cell change: > 3 cell ID changes in 10 s without RSSI drop.
5. RSSI anomaly: below -100 dBm to above -50 dBm instantly.

Constraints: standard library only; per-instance state allowed; `__main__` self-test with benign and malicious samples.
