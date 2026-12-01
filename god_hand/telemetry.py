from __future__ import annotations
import json
import queue
import time
from typing import Iterable
from .events import GodHandEvent, EventKind, Severity


class TelemetrySource:
    """Read-only event source. Implementations must never mutate guests."""

    def start(self) -> None: ...
    def stop(self) -> None: ...
    def events(self) -> Iterable[GodHandEvent]: ...


class QueueSource(TelemetrySource):
    """Live source fed by a trusted host-side adapter (eBPF loader, bridges)."""

    def __init__(self, maxsize: int = 100_000) -> None:
        self._q: "queue.Queue[GodHandEvent]" = queue.Queue(maxsize=maxsize)
        self._running = False
        self.overflows = 0

    def push(self, ev: GodHandEvent) -> None:
        try:
            self._q.put_nowait(ev)
        except queue.Full:
            # Telemetry loss is itself a signal: drop backlog, emit a notice.
            self.overflows += 1
            with self._q.mutex:
                self._q.queue.clear()
            self._q.put_nowait(GodHandEvent(
                kind=EventKind.GUEST_CTX, guest_id=ev.guest_id,
                severity=Severity.NOTICE,
                payload={"reason": "telemetry_overflow"}))

    def start(self) -> None:
        self._running = True

    def stop(self) -> None:
        self._running = False

    def events(self) -> Iterable[GodHandEvent]:
        while self._running or not self._q.empty():
            try:
                yield self._q.get(timeout=0.5)
            except queue.Empty:
                continue


class JSONLSource(TelemetrySource):
    """Replay source for lab evaluation and forensic replay."""

    def __init__(self, path: str, follow: bool = False) -> None:
        self.path = path
        self.follow = follow
        self._stop = False

    def start(self) -> None:
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def events(self) -> Iterable[GodHandEvent]:
        with open(self.path, "r") as f:
            while not self._stop:
                line = f.readline()
                if not line:
                    if not self.follow:
                        return
                    time.sleep(0.2)
                    continue
                line = line.strip()
                if not line:
                    continue
                raw = json.loads(line)
                # Forensic records wrap events as {"type": "event", "data": {...}}
                if raw.get("type") == "event":
                    raw = raw["data"]
                elif raw.get("type") == "decision":
                    continue
                yield GodHandEvent.from_dict(raw)
