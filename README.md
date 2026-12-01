# God Hand

**A host-side intervention architecture for detecting and containing nested-hypervisor abuse in KVM.**
Lewis Seals Publishing L3C · Design by Laila Star Seals

God Hand is a defensive control plane, not an exploit tool. It treats L0 (the host) as the final
authority and L1/L2 guests as untrusted. It observes nested-virtualization telemetry, scores it
explainably, and applies graduated containment with human approval for high-impact actions.

```
L1/L2 guests -> Observe -> Decide -> Act -> Learn
                telemetry   detect +    actuator   hash-chained
                + mobile    score +     + human    forensics +
                bridge      policy      approval   rule tuning
```

Paper: [docs/PAPER.md](docs/PAPER.md) (with citations and diagrams). Flowchart: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart (no root needed)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .[dev]
python -m pytest -q
make demo          # replays a synthetic incident, then verifies the hash chain
```

Run against a live host (reference eBPF path, needs root and BCC):

```bash
sudo godhand run --config-root configs --workload research_nested \
  --source ebpf --bpf-source ebpf/telemetry_bcc.c --mode monitor
```

## Safety defaults

| Property | Default |
|---|---|
| Mode | `monitor` (records, never acts) |
| `contain` mode | caps at snapshot; never freezes or terminates |
| Freeze / revoke nested / terminate | refused by the actuator without `approved=True` |
| Backend | `SimulatedBackend`; wire a real one behind your own authorization service |
| eBPF | read-only; no guest writes, no forced exits |
| Forensics | append-only, SHA-256 hash chain, `godhand verify <file>` |

## Layout

```
god_hand/        events, telemetry, detector, comparator, scorer, policy,
                 policy_resolver, actuator, forensics, main, cli, ebpf_loader
god_hand/bridge/ Spectrometry mobile bridge + reference MobileParser
ebpf/            read-only BCC telemetry program
configs/         per-workload policies, weights, ladders, suppression, approvals
goals/           Spectrometry goal template for generating parsers
tests/           unit tests + benign synthetic anomaly generators
docs/            paper, architecture, operations, ethics
```

## Status and honest limits

- Core pipeline, policy, actuator, forensics and mobile bridge are tested (15 tests).
- The eBPF program is a reference: tracepoint names and fields differ by kernel and it has not been validated on a live host here.
- Thresholds and weights are illustrative starting points; tune per environment.
- Not a production cloud security product. Use only in authorized environments.

## License

Apache-2.0 intended: add the full LICENSE text (GitHub's license picker does this).
See [docs/ETHICS.md](docs/ETHICS.md) for the defensive-use conditions.
