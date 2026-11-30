/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I2 expect=ok kfunc=scx_bpf_dsq_insert rule=I2.ops_state.transitions
 *
 * ops.dispatch inserts a task that already sits on a user DSQ, so the BPF scheduler does not own
 * it (ops_state NONE). finish_dispatch() drops the entry instead of linking the task into a
 * second DSQ (dispatch_enqueue() would WARN on a task that still has p->scx.dsq set).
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
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
		break;
	}
	scx_bpf_dsq_move_to_local(DSQ, 0);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i2_insert_unowned_in_dispatch",
};
