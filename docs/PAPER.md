# God Hand: A Host-Side Intervention Architecture for Detecting and Containing Nested-Hypervisor Abuse in KVM

**Laila Star Seals**
Lewis Seals Publishing L3C
December 2026 · Defensive design paper and evaluation plan · Reference implementation: this repository

---

## Abstract

Nested virtualization lets a guest virtual machine run its own hypervisor, which in turn hosts another guest. It enables legitimate workloads such as development sandboxes, malware-analysis laboratories, confidential-computing research and kernel testing [3][5]. It also creates a difficult security surface: an attacker who controls a level-one (L1) guest can build a level-two (L2) sandbox, manipulate nested translation structures and observe low-level processor transitions, so the host must reason about activity several layers removed from its direct control.

This paper proposes **God Hand**, a host-side intervention architecture for detecting and containing nested-hypervisor abuse in Linux KVM environments. God Hand is not an exploit tool. It is a defensive control plane that observes nested-virtualization telemetry, compares expected and shadow extended-page-table (EPT) state, scores anomalous VM-exits, and applies graduated containment. It is organized around four rings (observe, decide, act, learn), treats the host as the final authority and every nested guest as untrusted. The paper contributes a threat model, a telemetry model, an intervention policy model, a modular architecture with a tested reference implementation, an evaluation methodology for a local laboratory, and a discussion of dual-use risk. Its central argument is that nested-virtualization security requires not only detection but also *governed intervention*: the host must be able to throttle, freeze, snapshot, revoke or terminate a suspicious L1 guest before a sandbox becomes a sansbox.

**Keywords:** KVM, nested virtualization, extended page tables, VM-exit, hypervisor introspection, containment, KASAN, eBPF, defensive security

---

## 1. Introduction

Virtualization underpins modern computing. Cloud providers isolate tenants with virtual machines, developers use them for reproducibility, security teams for analysis, and researchers to study kernels, firmware and hypervisors [1]. Nested virtualization extends the model: in KVM terminology the host runs the level-zero hypervisor (L0), a guest on L0 may itself run a hypervisor (L1), and L1 may host a level-two guest (L2) [3][5]. The first practical design for this arrangement on x86, the Turtles project, showed that L0 must multiplex the hardware virtualization extensions so that L1 appears to own them [3].

The same arrangement is dangerous. If L1 is attacker-controlled, it can create a private world for L2: it can build nested virtual-machine control structures (VMCS12), construct nested EPT (EPT12), emit a small machine-code L2 guest and record every VM-exit. To L2 the world looks normal. To L0 the activity is nested translation, with addresses passing through several layers and many faults handled by L1 before L0 sees them [2][3]. The host is asked to protect a system whose immediate supervisor may be hostile.

Figure 1 shows the stack that motivates this work. A research runner uploads, builds and executes a payload in an attacker-controlled Debian L1 guest. Inside L1 a kernel module acts as a nested hypervisor, builds VMCS12 and EPT12, emits a tiny L2 guest and records VM-exits. L2 addresses translate from guest-virtual to guest-physical, then through EPT12 (owned by L1) and through nested translation to the L0 host. The L0 host is a Linux 6.1.74 KVM host with shadow EPT (EPT02), KVM reverse maps, KASAN instrumentation and a flag oracle.

**Figure 1. The nested-virtualization stack and its trust boundaries.**

```mermaid
flowchart TB
    RR["Research runner<br/>upload, build, execute"] --> L1
    subgraph L1["L1: attacker-controlled Debian guest (untrusted)"]
        NH["Kernel module acting as nested hypervisor<br/>builds VMCS12 and EPT12<br/>records every VM-exit"]
        subgraph L2["L2: tiny machine-code guest (untrusted)"]
            GVA["L2 GVA to L2 GPA"]
        end
        NH --> L2
        L2 --> E12["EPT12 (owned by L1)"]
    end
    E12 -- "nested translation" --> L0
    subgraph L0["L0: Linux 6.1.74 KVM host (trusted)"]
        SH["Shadow EPT / EPT02"]
        RM["KVM reverse maps"]
        KA["KASAN instrumentation"]
        OR["Flag oracle (tripwire)"]
    end
```

This paper asks a defensive question: *what should the host do when it observes nested-virtualization behavior that looks like abuse?* Detection alone is insufficient. A host that detects an anomaly but cannot intervene is a smoke alarm without a sprinkler. It must observe the right signals, decide under uncertainty, act proportionally and learn from outcomes, without breaking the legitimate nested workloads that developers, researchers and cloud customers depend on.

The proposed architecture, **God Hand**, is deliberately named for a host-side hand that can intervene when a nested stack begins to behave like a hostile simulation. It is a control-plane design, not a backdoor and not an exploit framework.

**Contributions.** (1) A threat model for nested-hypervisor abuse precise enough to guide defensive engineering without offensive procedures. (2) A telemetry model for host-side observation of nested translation and VM-exit behavior. (3) A four-ring intervention strategy. (4) A modular, tested reference implementation that runs in a local laboratory. (5) A discussion of ethics, dual-use risk and evaluation constraints. The audience is defenders, hypervisor engineers, cloud security architects and research reviewers.

**Scope.** This paper contains no exploit code, shell procedures, memory-corruption techniques or instructions for attacking cloud infrastructure. It does not describe how to bypass KASAN, shadow EPT or a flag oracle; it treats them as defensive tripwires. The intended use is local, authorized and defensive.

---

## 2. Background

### 2.1 KVM and nested virtualization

KVM is a Linux hypervisor that uses hardware virtualization extensions such as Intel VT-x or AMD-V [1][2]. The host kernel runs L0; each virtual machine runs as a user-space process with virtual CPUs and memory. When a guest executes an operation that needs hypervisor attention, the processor exits to L0 (a VM-exit).

Nested virtualization adds a layer. L1 maintains a VMCS12 describing L2, while L0 maintains the hardware VMCS (VMCS02) that actually runs L2, merging its own policy with L1's wishes [3][6]. Memory is translated in stages: L2 guest-virtual addresses become L2 guest-physical addresses, which are translated through EPT12 (owned by L1), and then through EPT02 and shadow structures owned by L0 [3][6]. This pipeline is the technical heart of the security problem. If L1 controls EPT12 it controls the mapping L2 sees; if L1 controls the nested VMCS it controls when L2 exits and what L2 observes. L0 still owns the hardware and the final page tables, but its view of L2 is mediated.

### 2.2 Shadow EPT and reverse maps

L0 cannot trust L1's EPT12, so it builds a shadow representation of what should be mapped. KVM's MMU also keeps reverse maps (rmaps) that record which mappings reference a guest frame, so the host can ask who owns a page and why it is mapped [7]. Together they give a consistency check between what L1 claims and what L0 can verify. They are necessary but not sufficient: they detect translation inconsistencies, not intent, and a legitimate nested hypervisor builds the same kinds of structures as a malicious one.

### 2.3 KASAN and instrumentation

The Kernel Address Sanitizer instruments memory accesses to detect out-of-bounds and use-after-free errors [4][8]. In a KVM host, a KASAN report near a nested transition is a high-value tripwire. It is not a complete defense and it has performance cost, so it is one signal in a defense-in-depth strategy. Tracepoints, kprobes and eBPF programs provide further telemetry [9][10]; the challenge is collecting enough to detect abuse without unacceptable overhead or privacy cost.

### 2.4 Hypervisor introspection

Virtual-machine introspection (VMI) observes a guest from outside it, so a compromised guest cannot easily tamper with the observer. The idea was introduced by Garfinkel and Rosenblum [11] and has been developed into practical tooling such as LibVMI [12]. VMI faces a well-known semantic gap: raw host-visible state must be mapped back to guest meaning. God Hand sidesteps part of this gap by treating nested-virtualization *structure* (VMCS and EPT lifecycle, exit patterns) as the primary signal rather than guest-internal semantics.

### 2.5 Sandbox and sansbox

A sandbox is a controlled environment in which code runs with limited privilege. A **sansbox**, as used here, is a sandbox that has become ungoverned: the observed entity has gained enough control over the observation layer that the observer can no longer trust what it sees. Nested virtualization makes sansboxes possible because L1 mediates L2's view of memory, exits and time. God Hand exists to prevent that transition by guaranteeing that L0 retains the ability to intervene.

---

## 3. Threat Model

### 3.1 Adversary capabilities

The adversary controls the L1 guest with root privilege inside it. It can load a kernel module acting as a nested hypervisor, build nested control structures and nested page tables, emit a small L2 guest and record VM-exits. It may try to confuse L0's translation logic, evade tripwires, or maintain a persistent nested environment that survives ordinary monitoring, and it may behave like a legitimate nested workload for long periods. It does **not** control L0; if it did, the game is over. The model concerns preventing escalation from L1 to L0 and detecting abuse early.

### 3.2 Adversary goals

Goals may include probing host translation behavior, causing L0 to mishandle nested state, confusing shadow EPT or reverse maps, triggering or evading KASAN, observing host timing and exit behavior, maintaining a covert L2 environment, or using the nested stack as a laboratory for further exploitation. For a defender the precise goal matters less than the observable pattern: unexpected nested-hypervisor construction combined with anomalous exits and translation inconsistencies.

### 3.3 Trust boundaries

L0 is trusted; L1 and L2 are untrusted; hardware is trusted to the extent virtualization extensions behave correctly. The host's instrumentation, policy engine and forensic recorder are trusted only if isolated from the guest. Therefore God Hand runs on the host, never in L1; it may collect guest-originated telemetry but never relies on L1 to report truthfully, and it protects its own logs and policy state from guest access. This follows the classic principle of keeping the protection mechanism small, separate and non-bypassable [13].

### 3.4 Security properties

God Hand aims for five properties: **visibility** (observe nested lifecycle and exit patterns), **integrity** (compare expected and shadow translation state), **attribution** (tie activity to a specific L1 guest and vCPU), **containment** (throttle, freeze, snapshot, revoke or terminate) and **forensic completeness** (a replayable, tamper-evident record). These are goals evaluated under realistic constraints: some attacks will be missed, some legitimate workloads flagged, and some containment actions disruptive. The architecture makes those trade-offs explicit.

---

## 4. Design Principles

1. **Observe before acting.** Intervene on evidence, not suspicion alone.
2. **Least privilege.** Grant nested virtualization only when needed and revoke it when policy requires [13].
3. **Defense in depth.** Combine nested VMCS lifecycle, EPT shadow comparison, exit rates, KASAN and oracle flags; trust no single signal absolutely.
4. **Proportional response.** Start with low-impact actions and escalate only when evidence warrants.
5. **Human in the loop for high-impact actions.** Freeze, revoke and terminate require authenticated approval, consistent with incident-handling and access-control guidance [14][15].
6. **Privacy and minimization.** Do not collect guest payload contents unless necessary; truncate and govern forensic captures.
7. **No offensive payloads.** The prototype contains no exploit code; evaluation uses synthetic anomaly generators.

---

## 5. Architecture

God Hand is a host-side control plane of eight modules sharing a telemetry bus and a policy interface (Figure 2).

**Figure 2. God Hand architecture and the four rings.**

```mermaid
flowchart TD
    G["L1 guest / L2 probe (untrusted)"] --> T["Observe: telemetry collector<br/>read-only eBPF, KVM tracepoints"]
    SB["Spectrometry builder<br/>generates parsers"] --> MB["Observe: mobile bridge<br/>parsed radio logs"]
    T --> DS["Decide: detect and score<br/>nested detector, EPT comparator, exit scorer"]
    MB --> DS
    DS --> P["Decide: policy engine<br/>mode, thresholds, ladder"]
    P --> A["Act: containment actuator<br/>log, throttle, snapshot"]
    P --> H["Act: human approval<br/>freeze, revoke, terminate"]
    H --> A
    A --> F["Learn: forensic recorder<br/>hash-chained JSONL"]
    F --> R["Learn: tune baselines and rules"]
    R -. "feedback" .-> P
```

### 5.1 Telemetry collector

Gathers read-only, host-side signals: nested VMCS creation and destruction, EPT12 construction and updates, VM-exit reasons and rates, shadow EPT mismatches, reverse-map inconsistencies, KASAN reports and oracle state. Signals are normalized into a common event schema with timestamps, guest identifiers, vCPU identifiers and severity. High-frequency exits can produce enormous data volumes, so the collector supports sampling, aggregation and ring buffers; eBPF ring buffers are a natural fit [9][10]. In the reference implementation the guest key is the host process ID of the QEMU process, never a guest-supplied value. Buffer overflow is itself treated as a signal (`telemetry_loss`).

### 5.2 Nested hypervisor detector

Identifies the lifecycle of a nested hypervisor inside L1: control-structure creation, nested page-table construction, L2 emission and the associated exit pattern. It does not infer intent; it reports "guest X created a nested hypervisor at time T." Authorization is a separate, host-verified attribute, so a guest cannot obtain a pass by labeling itself a development sandbox.

### 5.3 EPT shadow comparator

Compares expected translation state with shadow state and classifies divergence by type, frequency and location. Divergence is not automatically malicious. Repeated mismatches in sensitive regions (kernel text, the KVM module, shadow VMCS, EPT roots), or mismatches that coincide with exit spikes, raise the score. Integration with reverse maps lets the host ask who owns a page and whether the mapping is consistent with policy [7]. The reference implementation uses a sliding time window and never re-counts its own alerts.

### 5.4 VM-exit anomaly scorer

Converts raw telemetry into an **explainable** 0-100 score. Every point is attributed to a named factor (for example `vm_exit_burst`, `ept_exit_with_nested`, `unauthorized_nested`, `oracle_flag`, `kasan_report`), so a reviewer can see why an alert fired. This design choice follows the general anomaly-detection literature's emphasis on context: the same exit pattern is benign for a known development workload and suspicious for a fresh, unauthorized nested stack [16].

### 5.5 Policy engine

Maps scores and context to actions through allowlists, thresholds, time windows and escalation ladders, in four modes: *monitor* (record only), *recommend* (record what would be done), *contain* (apply low-impact actions; cap at snapshot) and *enforce* (full ladder, still gated by human approval). The engine is deterministic and auditable: identical inputs always yield identical decisions, each recording inputs, rule and action.

### 5.6 Containment actuator

Executes graduated actions: enhanced logging, throttling, snapshot, freeze, revoke nested virtualization, terminate, and recover from a known-good snapshot. Each has a scope, duration and rollback path where possible. The actuator **refuses** freeze, revoke and terminate unless the decision carries an approval, and a per-guest dwell time prevents the same action from re-firing in a loop.

### 5.7 Forensic recorder

Preserves the event timeline, decisions and actions in append-only JSON Lines. Each record contains the SHA-256 of the previous record, forming a hash chain; `godhand verify` detects tampering or truncation. Replay through the same policy engine reproduces every decision an analyst saw, which supports post-incident review in line with incident-handling practice [14].

### 5.8 Oracle interface

Treats hardware or hypervisor flags, such as the flag oracle in Figure 1, as tripwires. God Hand never tries to bypass an oracle; it consumes oracle state as a high-weight signal and considers containment when an unexpected transition is reported.

---

## 6. Intervention Strategy: Four Rings

### 6.1 Ring 1: Observe

Collect telemetry from KVM tracepoints, shadow-EPT comparison, reverse maps, KASAN and oracle state, and keep a baseline per guest class (development sandbox, malware-analysis laboratory, production tenant, research workload). Observation is continuous but adaptive: sample when quiet, collect more when a nested hypervisor appears, enter a high-fidelity mode when a pattern looks suspicious.

### 6.2 Ring 2: Decide

The policy engine fuses signals. Representative rules: unauthorized nested hypervisor raises the score; nested VMCS creation coinciding with an EPT-violation burst raises it; shadow mismatches in sensitive regions raise it; a KASAN report near a nested transition raises it to critical; an unexpected oracle flag raises it; a stable match to a known benign workload lowers it. Workload classes carry different baselines and weights (Table 1), and **authorization is separate from classification**.

**Table 1. Workload classes in the reference rule pack.**

| Workload | Nested virtualization | Posture |
|---|---|---|
| `dev_sandbox` | Expected, time-limited grant | Near-zero false positives, still catch unauthorized guests |
| `malware_analysis` | Expected, isolated network | Contain and preserve evidence; snapshot early |
| `production_tenant` | Disabled unless granted (1 h TTL) | Any nested VMCS is suspicious; strict ladder |
| `research_nested` | Per-session token | Detect unauthorized stacks; full timeline for every session |
| `mobile_analysis` | Isolated radio lab | Weight radio indicators; freeze needs human |

### 6.3 Ring 3: Act

A low score triggers enhanced logging; medium, throttling and a snapshot; high, freeze and revocation of nested virtualization; critical, termination with forensic preservation (Figure 3). Actions are reversible where possible; termination is irreversible and reserved for the most serious cases or laboratory evaluation.

**Figure 3. Escalation ladder and approval gate.**

```mermaid
stateDiagram-v2
    [*] --> Monitoring
    Monitoring --> EnhancedLogging: score 15+
    EnhancedLogging --> Throttled: score 35+
    Throttled --> Snapshotted: score 50+
    Snapshotted --> AwaitApproval: score 70+
    AwaitApproval --> Frozen: approved
    AwaitApproval --> Snapshotted: timeout (never auto-terminate)
    Frozen --> NestedRevoked: score 80+ and approved
    NestedRevoked --> Terminated: score 92+ and approved
    Throttled --> Monitoring: score decays
    Frozen --> Monitoring: operator resumes
    Terminated --> [*]
```

### 6.4 Ring 4: Learn

After an incident or false positive, update baselines and rules. Analysts label alerts; precision, recall and operator burden are tracked over time; rule changes are reviewed and audited. Learning is governed so that an adversary cannot slowly train the system to accept abuse.

**Figure 4. Incident timeline (sequence).**

```mermaid
sequenceDiagram
    participant G as L1 guest
    participant C as Collector
    participant S as Detector and scorer
    participant P as Policy engine
    participant A as Actuator
    participant H as Human approver
    participant F as Forensic recorder
    G->>C: nested VMCS create, EPT updates, exit burst
    C->>S: normalized events
    S->>P: score 74 with named factors
    P->>F: decision recorded
    P->>A: recommend freeze (high impact)
    A->>H: request approval
    H-->>A: approve with ticket and justification
    A->>G: freeze vCPUs
    A->>F: action recorded
```

---

## 7. Reference Implementation

The accompanying repository implements the architecture in Python with a read-only BCC/eBPF telemetry program [9][10]. Table 2 maps modules to sections.

**Table 2. Modules and where they appear in this paper.**

| Module | Source file | Section |
|---|---|---|
| Event schema | `god_hand/events.py` | 5.1 |
| Telemetry sources | `telemetry.py`, `ebpf_loader.py`, `ebpf/telemetry_bcc.c` | 5.1 |
| Nested detector | `detector.py` | 5.2 |
| EPT comparator | `comparator.py` | 5.3 |
| Anomaly scorer | `scorer.py` | 5.4 |
| Policy engine and resolver | `policy.py`, `policy_resolver.py` | 5.5 |
| Actuator | `actuator.py` | 5.6 |
| Forensic recorder | `forensics.py` | 5.7 |
| Mobile bridge | `bridge/` | 7.1 |

### 7.1 Extension: Spectrometry mobile bridge

Mobile-network analysis laboratories commonly run an Android guest under nested virtualization. God Hand therefore accepts telemetry from a *bridge* that turns radio-side logs into the same event schema, so one policy engine governs both layers. Indicators defended against include false base stations that page by permanent identity (IMSI) rather than temporary identity (TMSI), downgrades from 5G/4G to 2G, malformed or oversized SMS payloads including WAP Push headers, rapid forced handovers and abrupt signal-strength jumps [17][18][19]. A goal template lets the Spectrometry autonomous coding agent generate the parser; the bridge loads it, validates every returned field (event kind whitelist, risk score clamped to 0-100) and truncates raw log text to 256 bytes. Because loading a parser executes its code in the host process, parsers must be reviewed and installed read-only. A stdlib-only reference parser ships with the repository.

### 7.2 Safety properties verified by tests

The test suite checks that: monitor and recommend modes never act; contain mode never exceeds a snapshot; the actuator refuses unapproved high-impact actions and applies them once approved; dwell times block repeated actions; the forensic chain detects tampering; all five workload policies resolve; an end-to-end KASAN event under enforce mode produces a freeze decision that is withheld pending approval; and the mobile bridge rejects an unknown event kind and clamps out-of-range scores.

---

## 8. Evaluation Methodology

### 8.1 Hypotheses

H1: God Hand detects suspicious nested-hypervisor construction with low latency. H2: the EPT shadow comparator reduces false positives by separating benign updates from suspicious divergence. H3: graduated containment lowers host risk without excessive disruption to benign workloads. H4: the forensic recorder yields a replayable timeline sufficient for analysis. H5: overhead is acceptable for laboratory and selected production use.

### 8.2 Laboratory setup

A KVM host with a recent Linux kernel (6.1 or later, KASAN-enabled build for the tripwire experiments), an L1 Debian guest running a nested hypervisor for benign testing, and an L2 guest performing controlled memory accesses. Synthetic anomaly generators produce unusual exit patterns, nested VMCS churn and EPT updates without attempting to compromise the host.

### 8.3 Metrics

Detection latency (first suspicious event to alert), precision, recall, false-positive rate, overhead (CPU, memory and exit-rate impact on benign workloads), containment success (share of synthetic incidents where further suspicious activity was prevented), forensic completeness (share of relevant events captured and replayable) and mean time to recovery. Anomaly-detection practice recommends reporting precision and recall together with the operator burden of false alarms [16].

### 8.4 Ablations

Remove one module or signal at a time: with and without the EPT comparator, KASAN signals, oracle state and the mobile bridge, to identify which signals are most valuable and which are redundant. Also compare static thresholds against per-workload baselines.

### 8.5 Expected results and limitations

We expect detection of synthetic nested-hypervisor abuse with moderate overhead and acceptable false positives in a laboratory. These are hypotheses, not results: **no evaluation numbers are reported in this paper.** A determined adversary may evade telemetry, a legitimate workload may be flagged, and the prototype is not a production cloud security product.

---

## 9. Ethics, Safety and Dual Use

Nested-virtualization research is dual-use [3]. This paper takes a defensive stance: it provides no exploit code, offensive procedures or instructions for attacking cloud infrastructure. Researchers should obtain authorization, define scope, use isolated environments, avoid testing third-party clouds without explicit permission, follow coordinated disclosure for any vulnerability found [20], minimize data collection and protect privacy. Publication also needs care: telemetry details, tuned thresholds and containment parameters can help an attacker, so the repository's values are illustrative defaults and a dual-use statement and disclosure plan accompany it (`docs/ETHICS.md`).

---

## 10. Related Work

God Hand integrates several lines of work. Nested virtualization on x86 [3] and the KVM design [1] provide the mechanisms. Shadow EPT and reverse maps [7] provide translation integrity. CloudVisor showed that a thin nested hypervisor beneath a commodity one can protect tenants from the cloud provider's own hypervisor [21]; God Hand addresses the converse direction, protecting the host from a nested guest. KASAN [4][8] provides memory-safety tripwires, and virtual-machine introspection [11][12] provides out-of-guest observation. Anomaly-detection methods [16] supply scoring ideas, and incident-handling and control catalogs [14][15] supply the policy, approval and audit patterns. Compared with detection-only systems, God Hand emphasizes governed action; compared with generic intrusion prevention, it is specialized for nested virtualization and host-side translation; compared with introspection, it treats nested state as a first-class signal and adds graduated containment.

---

## 11. Limitations and Future Work

The semantic gap between host telemetry and guest intent is large; a legitimate nested hypervisor can look abusive. Overhead may be significant in high-exit workloads. An adversary may attempt to suppress telemetry or confuse the comparator. The policy engine may disrupt legitimate users. The eBPF program is a reference that must be validated against the tracepoints of the target kernel. Future work: formal policy specification, hardware-assisted telemetry, cross-hypervisor portability, privacy-preserving forensics, human-in-the-loop review studies, and interaction with confidential computing, where host visibility is intentionally limited. Red-team exercises under strict ethical controls should test the architecture's resilience.

---

## 12. Conclusion

Nested virtualization is a powerful capability that creates a complex security surface. An attacker-controlled L1 guest can build a private L2 world, manipulate nested translation and record VM-exits, so the host must not assume the nested stack is honest. God Hand provides visibility, integrity checks, attribution, containment and forensics through four rings (observe, decide, act, learn), treating shadow EPT, reverse maps, KASAN and oracle flags as defensive signals and applying graduated, human-governed containment. The central lesson is simple: *a sandbox is only a sandbox if the host can still intervene.* God Hand is a design for that intervention.

---

## References

[1] A. Kivity, Y. Kamay, D. Laor, U. Lublin and A. Liguori, "kvm: the Linux Virtual Machine Monitor," in *Proceedings of the Linux Symposium*, vol. 1, 2007, pp. 225-230.

[2] Intel Corporation, *Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3C: System Programming Guide, Part 3* (VMX, VMCS and EPT chapters).

[3] M. Ben-Yehuda, M. D. Day, Z. Dubitzky, M. Factor, N. Har'El, A. Gordon, A. Liguori, O. Wasserman and B.-A. Yassour, "The Turtles Project: Design and Implementation of Nested Virtualization," in *Proc. 9th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2010.

[4] K. Serebryany, D. Bruening, A. Potapenko and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proc. USENIX Annual Technical Conference (ATC)*, 2012.

[5] The Linux Kernel documentation, "Nested VMX," *Documentation/virt/kvm/x86/nested-vmx.rst*.

[6] The Linux Kernel documentation, "The x86 Kernel Virtual Machine," including nested virtualization notes, *Documentation/virt/kvm/*.

[7] The Linux Kernel documentation, "The x86 kvm shadow mmu," *Documentation/virt/kvm/x86/mmu.rst* (shadow paging, EPT and reverse maps).

[8] The Linux Kernel documentation, "The Kernel Address Sanitizer (KASAN)," *Documentation/dev-tools/kasan.rst*.

[9] B. Gregg, *BPF Performance Tools*. Addison-Wesley, 2019.

[10] The Linux Kernel documentation, "BPF ring buffer," *Documentation/bpf/ringbuf.rst*.

[11] T. Garfinkel and M. Rosenblum, "A Virtual Machine Introspection Based Architecture for Intrusion Detection," in *Proc. Network and Distributed System Security Symposium (NDSS)*, 2003.

[12] B. D. Payne, "Simplifying Virtual Machine Introspection Using LibVMI," Sandia National Laboratories, Report SAND2012-7818, 2012.

[13] J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems," *Proceedings of the IEEE*, vol. 63, no. 9, pp. 1278-1308, 1975.

[14] P. Cichonski, T. Millar, T. Grance and K. Scarfone, *Computer Security Incident Handling Guide*, NIST Special Publication 800-61 Rev. 2, 2012.

[15] Joint Task Force, *Security and Privacy Controls for Information Systems and Organizations*, NIST Special Publication 800-53 Rev. 5, 2020.

[16] V. Chandola, A. Banerjee and V. Kumar, "Anomaly Detection: A Survey," *ACM Computing Surveys*, vol. 41, no. 3, article 15, 2009.

[17] A. Dabrowski, N. Pianta, T. Klepp, M. Mulazzani and E. Weippl, "IMSI-Catch Me If You Can: IMSI-Catcher-Catchers," in *Proc. 30th Annual Computer Security Applications Conference (ACSAC)*, 2014.

[18] 3GPP, *Technical realization of the Short Message Service (SMS)*, TS 23.040 (user data header and PDU structure).

[19] Electronic Frontier Foundation, "Rayhunter," open-source cellular-surveillance detection tool, https://github.com/EFForg/rayhunter.

[20] A. D. Householder, G. Wassermann, A. Manion and C. King, *The CERT Guide to Coordinated Vulnerability Disclosure*, Carnegie Mellon University Software Engineering Institute, Special Report CMU/SEI-2017-SR-022, 2017.

[21] F. Zhang, J. Chen, H. Chen and B. Zang, "CloudVisor: Retrofitting Protection of Virtual Machines in Multi-tenant Cloud with Nested Virtualization," in *Proc. 23rd ACM Symposium on Operating Systems Principles (SOSP)*, 2011.

*Reference check:* bibliographic details were prepared from memory without internet access; verify page numbers, report numbers and URLs against the originals before submission or publication.

---

*Copyright 2026 Laila Star Seals and Lewis Seals Publishing L3C. Paper text: CC BY 4.0 (suggested). Code: Apache-2.0 (suggested).*
