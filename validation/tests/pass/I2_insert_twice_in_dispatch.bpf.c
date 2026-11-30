/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I2 expect=ok kfunc=scx_bpf_dsq_insert rule=I2.ops_state.transitions
 *
 * ops.enqueue keeps every task BPF-owned (QUEUED) in a pid queue; ops.dispatch inserts each one
 * twice. finish_dispatch() claims the task with QUEUED -> DISPATCHING once; the second buffer
 * entry finds NONE and is dropped instead of linking the task into a second DSQ.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 4096);
	__type(value, s32);
} pids SEC(".maps");

void BPF_STRUCT_OPS(t_enqueue, struct task_struct *p, u64 enq_flags)
{
	s32 pid = p->pid;

	if (bpf_map_push_elem(&pids, &pid, 0)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
		return;
	}
	scx_bpf_kick_cpu(scx_bpf_task_cpu(p), SCX_KICK_IDLE);
}

void BPF_STRUCT_OPS(t_dispatch, s32 cpu, struct task_struct *prev)
{
	struct task_struct *p;
	s32 pid;
	int i;

	bpf_for(i, 0, 8) {
		if (bpf_map_pop_elem(&pids, &pid))
			break;
		p = bpf_task_from_pid(pid);
		if (!p)
			continue;
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
		scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, 0);
		bpf_task_release(p);
	}
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i2_insert_twice_in_dispatch",
};
