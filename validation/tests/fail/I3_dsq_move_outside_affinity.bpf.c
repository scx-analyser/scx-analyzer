/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I3 expect=runtime_error kfunc=scx_bpf_dsq_move rule=I3.affinity.remote_local_dsq reason="not allowed for"
 *
 * ops.dispatch moves pinned tasks (per-CPU kthreads, nr_cpus_allowed == 1) to another CPU's local
 * DSQ with scx_bpf_dsq_move. move_task_between_dsqs() calls task_can_run_on_remote_rq(enforce=true),
 * which reports it with scx_error and falls back to the global DSQ.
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
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, DSQ, 0) {
		/* migration-disabled tasks fail with a different message */
		if (p->nr_cpus_allowed == 1 && !is_migration_disabled(p)) {
			s32 target = (bpf_cpumask_first(p->cpus_ptr) + 1) % scx_bpf_nr_cpu_ids();

			scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_LOCAL_ON | target, 0);
			break;
		}
	}
	scx_bpf_dsq_move_to_local(DSQ, 0);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i3_dsq_move_outside_affinity",
};
