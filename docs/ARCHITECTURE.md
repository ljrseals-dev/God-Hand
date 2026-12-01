# God Hand architecture

Lewis Seals Publishing L3C

```mermaid
flowchart TD
    L1["L1 guest / L2 probe<br/>(untrusted)"] --> T["Observe: telemetry collector<br/>read-only eBPF, KVM trace"]
    SB["Spectrometry builder<br/>generates parsers"] --> MB["Observe: mobile bridge<br/>parsed radio logs"]
    T --> D["Decide: detect and score<br/>nested detector, EPT comparator, exit scorer"]
    MB --> D
    D --> P["Decide: policy engine<br/>mode, thresholds, ladder"]
    P --> A["Act: containment actuator<br/>log, throttle, snapshot"]
    P --> H["Act: human approval<br/>freeze, revoke, terminate"]
    H --> A
    A --> F["Learn: forensic recorder<br/>hash-chained JSONL"]
    F --> R["Learn: tune baselines"]
    R -.-> P
```

## Trust stack

```mermaid
flowchart TB
    subgraph L0["L0: trusted host (KVM, shadow EPT, reverse maps, KASAN, oracle)"]
        GH["God Hand control plane"]
    end
    subgraph L1["L1: untrusted guest"]
        NH["nested hypervisor: VMCS12, EPT12"]
        subgraph L2["L2: untrusted probe guest"]
            X["L2 GVA to GPA"]
        end
    end
    L1 -- "nested translation" --> L0
    GH -. "observes" .-> L1
```

## Escalation ladder (default)

| Score | Action | Reversible | Human approval |
|---|---|---|---|
| 0-14 | continue_monitoring | n/a | no |
| 15-34 | enhanced_logging | yes | no |
| 35-49 | throttle | yes | no |
| 50-69 | snapshot | yes | no |
| 70-79 | freeze | yes | yes |
| 80-91 | revoke_nested | yes | yes |
| 92-100 | terminate | no | yes |

`monitor` and `recommend` never act. `contain` caps at snapshot. `enforce` applies the full ladder, and
the actuator still refuses high-impact actions until a human approves.
