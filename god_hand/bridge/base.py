from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Iterator
from ..events import GodHandEvent


class Bridge(ABC):
    """Turns raw telemetry lines into GodHandEvents."""

    @abstractmethod
    def process_line(self, raw_line: str) -> list[GodHandEvent]: ...

    def process_stream(self, stream) -> Iterator[GodHandEvent]:
        for line in stream:
            line = line.strip()
            if line:
                yield from self.process_line(line)
