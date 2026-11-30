/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I2 expect=ok kfunc=scx_bpf_dsq_move rule=I2.dsq_move.ownership_recheck
 *
 * After a task is moved off the iterated DSQ, a second scx_bpf_dsq_move() of the same task must
 * fail the nldsq_cursor_lost_task() re-check (p->scx.dsq no longer the source DSQ). A second
 * successful move is reported with scx_bpf_error(), so only the re-check yields ok.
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
		if (scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_GLOBAL, 0) &&
		    scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, SCX_DSQ_GLOBAL, 0))
			scx_bpf_error("moved %s[%d] twice", p->comm, p->pid);
		break;
	}
	scx_bpf_dsq_move_to_local(DSQ, 0);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i2_dsq_move_twice",
};
