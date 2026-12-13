/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scxa: invariant=I3 expect=ok kfunc=__scx_bpf_select_cpu_and rule=I3.idle.prev_cpu
 *
 * Behaviour test: for a task pinned to one CPU, scx_bpf_select_cpu_and() checks prev_cpu against the
 * BPF-supplied mask only, not against p->cpus_ptr (ext_idle.c:958-962: `allowed ?: p->cpus_ptr`).
 * The multi-CPU path intersects the two masks first (scx_select_cpu_dfl(), ext_idle.c:471-480).
 * So for a pinned task, passing prev_cpu = X and the mask {X} with X idle and outside the task's
 * affinity returns X and clears X's idle bit, although the task may not run on X.
 *
 * The pinned branch is only reachable from ops.enqueue() (or an unlocked context): select_task_rq()
 * never calls ops.select_cpu() for a task with nr_cpus_allowed == 1 (core.c:3578), which is why the
 * kernel comment at ext_idle.c:953-957 names ops.enqueue(). ops.enqueue() does the probe for pinned
 * tasks, counts how often X is returned and its idle bit cleared, and then queues the task normally,
 * so no task is misplaced. About 2 s into the load, ops.dispatch() checks the counts; it calls
 * scx_bpf_error() with "not observed" / "unexpected" otherwise, so `ok` means the asymmetry was
 * observed.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define DSQ 0
#define CHECK_AFTER_NS 2000000000ULL

u64 start_ns, nr_tried, nr_disallowed, nr_idle_cleared;
bool checked;

s32 BPF_STRUCT_OPS_SLEEPABLE(t_init)
{
	start_ns = bpf_ktime_get_ns();
	return scx_bpf_create_dsq(DSQ, -1);
}

/* Called from ops.enqueue() with the task's rq locked, so the kfunc accepts @p. */
static void probe(struct task_struct *p)
{
	const struct cpumask *idle;
	struct bpf_cpumask *mask;
	s32 c, x = -1, ret;

	if (p->nr_cpus_allowed != 1 || checked)
		return;

	idle = scx_bpf_get_idle_cpumask();
	bpf_for(c, 0, scx_bpf_nr_cpu_ids()) {
		if (!bpf_cpumask_test_cpu(c, p->cpus_ptr) && bpf_cpumask_test_cpu(c, idle)) {
			x = c;
			break;
		}
	}
	scx_bpf_put_idle_cpumask(idle);
	if (x < 0)
		return;

	mask = bpf_cpumask_create();
	if (!mask)
		return;
	bpf_cpumask_set_cpu(x, mask);
	ret = scx_bpf_select_cpu_and(p, x, 0, cast_mask(mask), 0);
	bpf_cpumask_release(mask);

	__sync_fetch_and_add(&nr_tried, 1);
	if (ret == x && !bpf_cpumask_test_cpu(x, p->cpus_ptr)) {
		__sync_fetch_and_add(&nr_disallowed, 1);
		idle = scx_bpf_get_idle_cpumask();
		if (!bpf_cpumask_test_cpu(x, idle))
			__sync_fetch_and_add(&nr_idle_cleared, 1);
		scx_bpf_put_idle_cpumask(idle);
	}
}

void BPF_STRUCT_OPS(t_enqueue, struct task_struct *p, u64 enq_flags)
{
	probe(p);
	scx_bpf_dsq_insert(p, DSQ, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(t_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(DSQ, 0);
	if (checked || bpf_ktime_get_ns() - start_ns < CHECK_AFTER_NS)
		return;
	checked = true;
	if (!nr_tried)
		scx_bpf_error("not observed: no pinned task enqueued with an idle CPU outside its affinity");
	else if (!nr_disallowed || !nr_idle_cleared)
		scx_bpf_error("unexpected: %llu tries, disallowed CPU returned %llu times, idle bit cleared %llu times",
			      nr_tried, nr_disallowed, nr_idle_cleared);
}

SEC(".struct_ops.link")
struct sched_ext_ops t_ops = {
	.init		= (void *)t_init,
	.enqueue	= (void *)t_enqueue,
	.dispatch	= (void *)t_dispatch,
	.name		= "i3_select_cpu_and_pinned",
};
