/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SCX_EXP_INTF_H
#define __SCX_EXP_INTF_H

#ifndef __VMLINUX_H__
typedef unsigned int u32;
typedef unsigned long long u64;
#endif

enum exp_stop_reason {
	/* ops.stopping(runnable=false): blocked/slept */
	REASON_SLEEP		= 0,
	/* ops.stopping(runnable=true) with slice == 0 */
	REASON_EXPIRED		= 1,
	/* ops.stopping(runnable=true) with slice left: preempted */
	REASON_PREEMPT		= 2,
	/*
	 * Slice ran out with nothing else to run: the kernel keeps the task on
	 * the CPU without stopping/running, so ops.dispatch() ends the sample.
	 */
	REASON_EXPIRED_KEEP	= 3,
	NR_REASONS		= 4,
};

struct exp_sample {
	u64 start_ns;
	u64 dur_ns;
	u64 slice_left_ns;
	u32 pid;
	u32 cpu;
	u32 reason;
	u32 gen;
};

#endif /* __SCX_EXP_INTF_H */
