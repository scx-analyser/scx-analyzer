/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I2 expect=ok kfunc=scx_bpf_dsq_move_to_local rule=I2.holding_cpu.handoff
 *
 * Every CPU's ops.dispatch moves the head of a shared DSQ to the next CPU's local DSQ
 * (scx_bpf_dsq_move, remote migration) and then consumes from the same DSQ
 * (scx_bpf_dsq_move_to_local, holding_cpu claim). Under load the two race on the same tasks;
 * the ownership re-checks must keep every task on one DSQ with no WARN.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define DSQ 0

s32 BPF_STRUCT_OPS_SLEEPABLE(t_init)
{
	return scx_bpf_create_dsq(DSQ, -1);
}

void BPF_STRUCT_OPS(t_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, DSQ, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(t_dispatch, s32 cpu, struct task_struct *prev)
{
	s32 target = (cpu + 1) % scx_bpf_nr_cpu_ids();
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, DSQ, 0) {
		/* a move to a local DSQ the task can't run on is a runtime error, not a fallback */
		if (!is_migration_disabled(p) && bpf_cpumask_test_cpu(target, p->cpus_ptr) &&
		    scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_LOCAL_ON | target, 0))
			scx_bpf_kick_cpu(target, 0);
		break;
	}
	scx_bpf_dsq_move_to_local(DSQ, 0);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i2_dsq_move_races_move_to_local",
};
