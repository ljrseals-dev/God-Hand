from __future__ import annotations
import hashlib
import json
import os
import threading
from time import time_ns
from .events import GodHandEvent
from .policy import Decision


class ForensicRecorder:
    """Append-only, hash-chained JSONL. verify() detects tampering."""

    GENESIS = "0" * 64

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._prev = self.GENESIS

    def _append(self, record: dict) -> None:
        record["prev_hash"] = self._prev
        record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        with self._lock, open(self.path, "a") as f:
            f.write(json.dumps(record) + "\n")
        self._prev = record["hash"]

    def event(self, ev: GodHandEvent) -> None:
        self._append({"type": "event", "ts": time_ns(), "data": ev.to_dict()})

    def decision(self, gid: str, d: Decision) -> None:
        self._append({"type": "decision", "ts": time_ns(), "guest_id": gid,
                      "data": {"action": d.action.value, "recommended": d.recommended.value,
                               "score": d.score, "factors": [f.__dict__ for f in d.factors],
                               "approved": d.approved, "approver": d.approver}})

    @classmethod
    def verify(cls, path: str) -> bool:
        prev = cls.GENESIS
        with open(path) as f:
            for line in f:
                rec = json.loads(line)
                h = rec.pop("hash")
                if rec["prev_hash"] != prev:
                    return False
                if hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
                    return False
                prev = h
        return True
