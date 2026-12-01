from __future__ import annotations
import argparse
import logging
import sys
from pathlib import Path
from .forensics import ForensicRecorder
from .main import GodHand
from .policy import Mode, PolicyConfig
from .policy_resolver import resolve_policy
from .telemetry import JSONLSource, QueueSource


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="godhand")
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run the orchestrator")
    run.add_argument("--config-root", required=True)
    run.add_argument("--workload", required=True)
    run.add_argument("--source", choices=["replay", "ebpf"], default="replay")
    run.add_argument("--replay-file")
    run.add_argument("--bpf-source", default="ebpf/telemetry_bcc.c")
    run.add_argument("--mode", choices=[m.value for m in Mode])
    run.add_argument("--forensics", default="./forensics.jsonl")
    ver = sub.add_parser("verify", help="verify a forensic hash chain")
    ver.add_argument("path")
    args = ap.parse_args(argv)

    if args.cmd == "verify":
        ok = ForensicRecorder.verify(args.path)
        print("chain intact" if ok else "CHAIN BROKEN")
        return 0 if ok else 2

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    eff = resolve_policy(Path(args.config_root), args.workload)
    cfg = PolicyConfig(mode=Mode(args.mode or eff.raw.get("mode", "monitor")),
                       thresholds=eff.thresholds, weights=eff.weights,
                       ladder=eff.ladder, baseline_exits_per_sec=eff.baseline_exits)
    if args.source == "replay":
        if not args.replay_file:
            ap.error("--replay-file is required for replay")
        source = JSONLSource(args.replay_file)
    else:
        from .ebpf_loader import EBPFLoader, EventDecoder
        source = QueueSource()
        EBPFLoader(args.bpf_source, source, EventDecoder()).start()
    GodHand(source, cfg, args.forensics).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
