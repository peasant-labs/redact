#!/bin/bash
# NEW in bench-handoff. Print kernel-ring counts that mark host memory pressure / VM freezes.
# Run before and after each run (or once per set) and diff the counts; the Dec 1 screen did this by hand.
# usage: dmesg-counts.sh [label]      prints one line:  DMESG label=... puff=N vmfork=N watchdog=N stalled_pools=N uptime_s=N
# `dmesg` needs permission (kernel.dmesg_restrict); on a host where it is denied the line says denied=1.
L=${1:-now}
if ! D=$(dmesg 2>/dev/null) || [ -z "$D" ]; then echo "DMESG label=$L denied=1"; exit 0; fi
c(){ printf '%s\n' "$D" | grep -c -E "$1" || true; }
echo "DMESG label=$L puff=$(c 'virtio_balloon.*Out of puff') vmfork=$(c 'crng reseeded due to virtual machine fork') watchdog=$(c "Failed with result 'watchdog'") stalled_pools=$(c 'stalled CPU-bound worker pools') uptime_s=$(cut -d. -f1 /proc/uptime)"
