from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
import yaml


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in override.items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _load(p: Path) -> dict:
    with p.open() as f:
        return yaml.safe_load(f) or {}


@dataclass
class EffectivePolicy:
    workload: str
    raw: dict = field(default_factory=dict)

    @property
    def thresholds(self) -> dict: return self.raw["thresholds"]
    @property
    def weights(self) -> dict: return self.raw["signal_weights"]
    @property
    def ladder(self) -> dict: return self.raw["escalation_ladder"]
    @property
    def baseline_exits(self) -> int:
        return int(self.raw.get("baseline", {}).get("exit_rate_per_sec", 50_000))


LADDER_FOR = {"production_tenant": "production_strict",
              "malware_analysis": "malware_lab",
              "mobile_analysis": "mobile_analysis"}


def resolve_policy(config_root: Path, workload: str,
                   guest_authorization: dict | None = None) -> EffectivePolicy:
    root = Path(config_root)
    defaults = _load(root / "policy_default.yaml")
    weights = _load(root / "rules" / "signal_weights.yaml")
    ladders = _load(root / "rules" / "escalation.yaml")["ladders"]
    wl = _load(root / "workloads" / f"{workload}.yaml")
    merged = _deep_merge(defaults, wl)
    merged["signal_weights"] = _deep_merge(
        {k: v["base"] for k, v in weights.get("weights", {}).items()},
        merged.get("signal_weights", {}))
    merged["escalation_ladder"] = ladders.get(LADDER_FOR.get(workload, "default"), ladders["default"])
    # Authorization counts only if the host verified it; classification never grants it.
    if guest_authorization and guest_authorization.get("verified"):
        merged["authorization"] = _deep_merge(merged.get("authorization", {}), guest_authorization)
    return EffectivePolicy(workload=workload, raw=merged)
