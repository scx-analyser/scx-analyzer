/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I2 expect=runtime_error kfunc=scx_bpf_dsq_insert rule=I2.ops_state.transitions reason="but trying to direct-dispatch"
 *
 * ops.enqueue owns only the task it is called for (QUEUEING). Direct-dispatching another task,
 * here the current one, fails the p == direct_dispatch_task check in mark_direct_dispatch().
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
	struct task_struct *cur = bpf_get_current_task_btf();

	if (cur->pid != p->pid)
		scx_bpf_dsq_insert(cur, DSQ, SCX_SLICE_DFL, 0);
	scx_bpf_dsq_insert(p, DSQ, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(t_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(DSQ, 0);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i2_direct_dispatch_other_task",
};
