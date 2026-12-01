/* Read-only BCC program. Observes KVM tracepoints; never writes guest state.
 * Guest key = host tgid of the QEMU process. Validate tracepoint fields on
 * your kernel (see /sys/kernel/tracing/events/kvm/). */
#include <uapi/linux/ptrace.h>

struct gh_event {
    u32 kind; u32 tgid; u64 ts_ns; u32 exit_reason; u32 flags; u32 region; u32 reserved;
};
BPF_RINGBUF_OUTPUT(gh_events, 1 << 12);
BPF_HASH(gh_nested_depth, u32, u32);

static __always_inline void emit(u32 kind, u32 reason, u32 flags, void *ctx) {
    struct gh_event e = {};
    e.kind = kind;
    e.tgid = bpf_get_current_pid_tgid() >> 32;
    e.ts_ns = bpf_ktime_get_ns();
    e.exit_reason = reason;
    e.flags = flags;
    gh_events.ringbuf_output(&e, sizeof(e), 0);
}

TRACEPOINT_PROBE(kvm, kvm_exit) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    u32 *d = gh_nested_depth.lookup(&tgid);
    emit(3, args->exit_reason, (d && *d > 0) ? 1 : 0, args);
    return 0;
}
TRACEPOINT_PROBE(kvm, kvm_nested_vmexit) {
    emit(3, args->exit_code, 1, args);
    return 0;
}
TRACEPOINT_PROBE(kvm, kvm_nested_vmexit_inject) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    u32 one = 1, *d = gh_nested_depth.lookup(&tgid);
    if (d) __sync_fetch_and_add(d, 1); else gh_nested_depth.update(&tgid, &one);
    emit(0, 0, 1, args);
    return 0;
}
