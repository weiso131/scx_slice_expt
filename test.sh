#!/usr/bin/env bash
# Load scx_exp, run stress-ng, measure one worker with the given slice.
# Run as yourself, not via sudo: it calls sudo only to load/unload scx_exp.
# Usage: ./test.sh [slice=100us] [seconds=120] [cpu=2] [workers=2]
set -euo pipefail

SLICE=${1:-100us}
DUR=${2:-120}
CPU=${3:-2}
WORKERS=${4:-2}

cd "$(dirname "$0")"
BIN=./target/release/scx_exp
SOCK=/run/scx_exp.sock
SCHED=
STRESS=

cleanup() {
	[[ -n $STRESS ]] && { kill "$STRESS" 2>/dev/null; wait "$STRESS" 2>/dev/null || true; }
	if [[ -n $SCHED ]]; then
		# SIGINT goes through sudo to scx_exp, which saves summary.csv and unloads.
		sudo kill -INT "$SCHED" 2>/dev/null || true
		wait "$SCHED" 2>/dev/null || true
	fi
}
trap cleanup EXIT

cargo build --release

if [[ -S $SOCK ]]; then
	echo "scx_exp already running, reusing it"
else
	sudo -v
	sudo "$BIN" run --out-dir results &
	SCHED=$!
	for _ in $(seq 50); do
		[[ -S $SOCK ]] && break
		kill -0 "$SCHED" 2>/dev/null || { echo "scx_exp failed to load" >&2; SCHED=; exit 1; }
		sleep 0.1
	done
	[[ -S $SOCK ]] || { echo "scx_exp socket did not appear" >&2; exit 1; }
	cat /sys/kernel/sched_ext/state /sys/kernel/sched_ext/root/ops 2>/dev/null || true
fi

# Several workers pinned to one CPU, so the target has to give up the CPU
# when its slice ends instead of running alone.
stress-ng --cpu "$WORKERS" --taskset "$CPU" --timeout $((DUR + 5))s &
STRESS=$!

PID=
for _ in $(seq 50); do
	PID=$(pgrep -P "$STRESS" | head -n1 || true)
	[[ -n $PID ]] && break
	sleep 0.1
done
[[ -n $PID ]] || { echo "no stress-ng worker found" >&2; exit 1; }

echo "stress-ng parent $STRESS, target worker $PID ($(cat /proc/$PID/comm)), slice $SLICE, cpu $CPU, ${DUR}s"
"$BIN" set "$PID" "$SLICE"
sleep "$DUR"

kill "$STRESS" 2>/dev/null || true
wait "$STRESS" 2>/dev/null || true
STRESS=

mkdir -p results
REPORT=results/report_${PID}_${SLICE}_$(date +%Y%m%d-%H%M%S).txt
{
	echo "stress-ng --cpu $WORKERS --taskset $CPU, target $PID, slice $SLICE, ${DUR}s"
	"$BIN" stats
} | tee "$REPORT"
"$BIN" clear
echo "report: $REPORT"

if [[ -n $SCHED ]]; then
	sudo kill -INT "$SCHED" 2>/dev/null || true
	wait "$SCHED" 2>/dev/null || true
	SCHED=
	echo "scx_exp unloaded: $(cat /sys/kernel/sched_ext/state)"
fi
