/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I3 expect=ok kfunc=scx_bpf_kick_cpu rule=I3.cpu_arg.kick_cpu offline_cpu=1
 *
 * Behaviour test: scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT | SCX_KICK_WAIT) on a possible but offline
 * CPU. ops_cpu_valid() accepts it (ext.c:8886), so the kick is recorded in this rq's kick masks
 * (8921-8926) with no scx_error. The online check is deferred to the irq work: kick_one_cpu() only
 * reschedules and waits for an online CPU (or itself) and otherwise clears the PREEMPT and WAIT bits
 * (ext.c:7863-7885). Without that check, waiting on a CPU that never schedules would stall the waiter.
 *
 * The harness takes CPU 1 offline before loading. ops.enqueue() kicks CPU 1 with WAIT on every enqueue.
 * About 2 s into the load, ops.dispatch() checks that kicks were issued; `ok` (no stall, no timeout,
 * scheduler still enabled) means the offline CPU was skipped.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define DSQ 0
#define OFF 1
#define CHECK_AFTER_NS 2000000000ULL

u64 start_ns, nr_kicks;
bool checked;

s32 BPF_STRUCT_OPS_SLEEPABLE(t_init)
{
	const struct cpumask *online = scx_bpf_get_online_cpumask();
	bool on = bpf_cpumask_test_cpu(OFF, online);

	scx_bpf_put_cpumask(online);
	if (on) {
		scx_bpf_error("setup: CPU %d is still online", OFF);
		return -EINVAL;
	}
	start_ns = bpf_ktime_get_ns();
	return scx_bpf_create_dsq(DSQ, -1);
}

void BPF_STRUCT_OPS(t_enqueue, struct task_struct *p, u64 enq_flags)
{
	__sync_fetch_and_add(&nr_kicks, 1);
	scx_bpf_kick_cpu(OFF, SCX_KICK_PREEMPT | SCX_KICK_WAIT);
	scx_bpf_dsq_insert(p, DSQ, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(t_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(DSQ, 0);
	if (checked || bpf_ktime_get_ns() - start_ns < CHECK_AFTER_NS)
		return;
	checked = true;
	if (!nr_kicks)
		scx_bpf_error("not observed: no kick of offline CPU %d", OFF);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i3_kick_wait_offline_cpu",
};
