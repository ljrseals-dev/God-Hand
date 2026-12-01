from __future__ import annotations
import importlib.util
import logging
from pathlib import Path
from ..events import GodHandEvent, EventKind, Severity
from .base import Bridge

log = logging.getLogger("god_hand.bridge.mobile")

VALID_KINDS = {k.value.upper(): k for k in EventKind if k.value.startswith("mobile_")}
VALID_SEVERITIES = {"info": Severity.INFO, "warn": Severity.WARN,
                    "high": Severity.HIGH, "critical": Severity.CRITICAL}


class SpectrometryMobileBridge(Bridge):
    """Loads a generated parser module and validates everything it returns.

    SECURITY: loading a parser executes its code in the host process. Only load
    parsers you reviewed and that live in a root-owned, non-writable directory.
    """

    def __init__(self, parser_path: str, guest_id: str) -> None:
        self.guest_id = guest_id
        self.parser = self._load(parser_path)

    @staticmethod
    def _load(path: str):
        p = Path(path).resolve()
        if not p.is_file():
            raise FileNotFoundError(p)
        spec = importlib.util.spec_from_file_location("mobile_parser", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not hasattr(mod, "MobileParser"):
            raise AttributeError("parser module missing MobileParser")
        return mod.MobileParser()

    def process_line(self, raw_line: str) -> list[GodHandEvent]:
        try:
            result = self.parser.parse_line(raw_line)
        except Exception as exc:
            log.error("parser failed: %s", exc)
            return []
        if not isinstance(result, dict):
            return []
        kind = VALID_KINDS.get(str(result.get("event_kind", "")).upper())
        if kind is None:
            log.warning("invalid kind: %r", result.get("event_kind"))
            return []
        try:
            risk = max(0, min(100, int(result.get("risk_score", 0))))
        except (TypeError, ValueError):
            risk = 0
        details = result.get("details", {})
        return [GodHandEvent(
            kind=kind, guest_id=self.guest_id,
            severity=VALID_SEVERITIES.get(result.get("severity", "info"), Severity.INFO),
            payload={"risk_score": risk,
                     "details": details if isinstance(details, dict) else {},
                     "raw_log": raw_line[:256]})]
