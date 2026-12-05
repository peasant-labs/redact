#!/bin/bash
# --- bench-handoff: configurable paths (defaults = original values) -----------
# BENCH_BASE      work tree for bin/ runs/ profiles/ dumps/ logs   (orig: /tmp/pr68-vs-pre)
# BENCH_DATASETS  directory holding the 001..007 set dirs         (orig: /workspace/peasant-labs/bench-datasets/sets)
# BENCH_HARNESS   directory holding these scripts                 (orig: $BENCH_BASE/harness; here: this script's dir)
# BENCH_SETS      (run-large.sh, run-fix-large.sh only) space-separated sets to process; default "005-500mb 006-1gb 007-2gb"
: "${BENCH_BASE:=/tmp/pr68-vs-pre}"
: "${BENCH_DATASETS:=/workspace/peasant-labs/bench-datasets/sets}"
: "${BENCH_HARNESS:=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export BENCH_BASE BENCH_DATASETS BENCH_HARNESS
# ------------------------------------------------------------------------------
# fixboth + fixcachenores ablations on 005-007, 1 run each (same protocol as 003/004 in run-all.sh).
# Runs after run-large.sh releases the heavy lock. Never re-harvests; skips a set with no pristine snapshot.
set -u
BASE=$BENCH_BASE
LOG=$BASE/fix-large.log
exec > >(tee -a "$LOG") 2>&1
echo "START $(date -Is)"
echo "fix binary sha256=$(sha256sum $BASE/bin/peasant-fix | cut -c1-16) peasant=$(cat $BASE/peasant.sha) redact68=$(cat $BASE/redact-68.sha)"
source <(awk '/^extract_one\(\)/,/^}$/' $BENCH_HARNESS/run-large.sh)
source <(awk '/^run_push\(\)/,/^}$/' $BENCH_HARNESS/run-large.sh)
ok=0; fail=0
for SET in ${BENCH_SETS:-005-500mb 006-1gb 007-2gb}; do
  if [ ! -d "$BASE/runs/$SET/data-home.pristine" ]; then echo "SKIP_NO_PRISTINE $SET"; continue; fi
  for V in fixboth fixcachenores; do
    if [ -f "$BASE/profiles/$SET/$V/push.1.err" ] && rg -q 'RTIME' "$BASE/profiles/$SET/$V/push.1.err"; then echo "ALREADY_DONE $SET/$V/1"; continue; fi
    if [ $V = fixboth ]; then export REDACT_MEMO=1 REDACT_NORESIDUE=1; else export REDACT_MEMO=2 REDACT_NORESIDUE=1; fi
    run_push "$SET" "$V" 1 || echo "PUSH_STOPPED $SET/$V/1"
    unset REDACT_MEMO REDACT_NORESIDUE
    extract_one "$SET" "$V" 1
    free -h | sed -n '2p'; df -h / /workspace | tail -2
  done
done
echo "SUMMARY push_ok=$ok push_fail=$fail"
echo "END $(date -Is)"
