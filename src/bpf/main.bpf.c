/* SPDX-License-Identifier: GPL-2.0 */
#include <scx/common.bpf.h>
#include "intf.h"

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

#define SHARED_DSQ 0

const volatile u64 default_slice_ns = 5ULL * 1000 * 1000;

/*
 * Written by userspace through the mmap'ed .bss. Update order is
 * target_pid = 0 -> target_gen++ -> target_slice_ns -> target_pid, so a
 * sample is only accepted if its gen still matches.
 */
volatile u32 target_pid;
volatile u32 target_gen;
volatile u64 target_slice_ns;

u64 nr_samples;
u64 nr_dropped;
u64 nr_slice_mismatch;

/* Only one target task, and its running/stopping are serialized by its rq. */
static u64 run_start_ns;
static u32 run_gen;
static bool run_active;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} samples SEC(".maps");

static __always_inline bool is_target(const struct task_struct *p)
{
	u32 pid = target_pid;

	return pid && p->pid == pid;
}

static __always_inline u64 task_slice(const struct task_struct *p)
{
	return is_target(p) ? target_slice_ns : default_slice_ns;
}

static void emit_sample(struct task_struct *p, u64 now, u32 reason)
{
	struct exp_sample *s;

	if (!run_active || run_gen != target_gen)
		goto out;

	s = bpf_ringbuf_reserve(&samples, sizeof(*s), 0);
	if (!s) {
		__sync_fetch_and_add(&nr_dropped, 1);
		goto out;
	}
	s->start_ns = run_start_ns;
	s->dur_ns = now - run_start_ns;
	s->slice_left_ns = p->scx.slice;
	s->pid = p->pid;
	s->cpu = bpf_get_smp_processor_id();
	s->reason = reason;
	s->gen = run_gen;
	bpf_ringbuf_submit(s, 0);
	__sync_fetch_and_add(&nr_samples, 1);
out:
	run_active = false;
}

s32 BPF_STRUCT_OPS(exp_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu;

	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
	if (is_idle)
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(p), 0);

	return cpu;
}

void BPF_STRUCT_OPS(exp_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, SHARED_DSQ, task_slice(p), enq_flags);
}

void BPF_STRUCT_OPS(exp_dispatch, s32 cpu, struct task_struct *prev)
{
	if (scx_bpf_dsq_move_to_local(SHARED_DSQ, 0))
		return;

	/*
	 * Nothing else to run and @prev's slice is used up: the kernel would
	 * keep it running on a default refill without calling stopping/running.
	 * Close the sample here and hand it a fresh target slice instead.
	 */
	if (prev && is_target(prev) && (prev->scx.flags & SCX_TASK_QUEUED) &&
	    !prev->scx.slice) {
		u64 now = bpf_ktime_get_ns();
		u32 gen = target_gen;

		emit_sample(prev, now, REASON_EXPIRED_KEEP);
		if (scx_bpf_task_set_slice(prev, target_slice_ns) &&
		    gen == target_gen) {
			run_start_ns = now;
			run_gen = gen;
			run_active = true;
		}
	}
}

void BPF_STRUCT_OPS(exp_running, struct task_struct *p)
{
	if (!is_target(p))
		return;

	if (p->scx.slice != target_slice_ns) {
		__sync_fetch_and_add(&nr_slice_mismatch, 1);
		run_active = false;
		return;
	}

	run_start_ns = bpf_ktime_get_ns();
	run_gen = target_gen;
	run_active = true;
}

void BPF_STRUCT_OPS(exp_stopping, struct task_struct *p, bool runnable)
{
	u64 now;
	u32 reason;

	if (!is_target(p))
		return;

	now = bpf_ktime_get_ns();
	if (!runnable)
		reason = REASON_SLEEP;
	else if (!p->scx.slice)
		reason = REASON_EXPIRED;
	else
		reason = REASON_PREEMPT;

	emit_sample(p, now, reason);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(exp_init)
{
	return scx_bpf_create_dsq(SHARED_DSQ, -1);
}

void BPF_STRUCT_OPS(exp_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(exp_ops,
	       .select_cpu	= (void *)exp_select_cpu,
	       .enqueue		= (void *)exp_enqueue,
	       .dispatch	= (void *)exp_dispatch,
	       .running		= (void *)exp_running,
	       .stopping	= (void *)exp_stopping,
	       .init		= (void *)exp_init,
	       .exit		= (void *)exp_exit,
	       .name		= "scx_exp");
