# Operations

## Deploy
1. Linux host with KVM, Python 3.10+, BCC (`python3-bpfcc`) for the live source.
2. `pip install -e .`, copy `configs/` to `/etc/godhand/`, install `deploy/godhand.service`.
3. Start in `monitor`; tune baselines for a week before moving to `contain`.

## Incident flow
1. Alert: note guest, score, factors from the forensic record.
2. Check authorization, workload class and grant TTL.
3. Choose the least-impact action that fits corroborated signals.
4. Approve high-impact actions through `configs/approvals/workflows.yaml` (operator id, ticket, justification).
5. Preserve `forensics.jsonl` to cold storage; run `godhand verify`.
6. Replay: `godhand run --source replay --replay-file forensics.jsonl --mode monitor`.

## Adding a Spectrometry parser
1. Write `goals/goal_<name>.md` (see the mobile template).
2. Generate the module, review it line by line, run its self-test.
3. Install it root-owned and non-writable; the bridge executes it in-process.
4. Add weights in `configs/rules/signal_weights.yaml` and a ladder step if it should drive containment.

## Failure behavior
- Parser exception: logged per line, nothing emitted.
- Queue overflow: backlog dropped, a `telemetry_overflow` notice is scored as `telemetry_loss`.
- Approval timeout: falls back to snapshot; never auto-terminates.
