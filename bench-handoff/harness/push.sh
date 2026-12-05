#!/bin/bash
# --- bench-handoff: configurable paths (defaults = original values) -----------
# BENCH_BASE      work tree for bin/ runs/ profiles/ dumps/ logs   (orig: /tmp/pr68-vs-pre)
# BENCH_DATASETS  directory holding the 001..007 set dirs         (orig: /workspace/peasant-labs/bench-datasets/sets)
# BENCH_HARNESS   directory holding these scripts                 (orig: $BENCH_BASE/harness; here: this script's dir)
: "${BENCH_BASE:=/tmp/pr68-vs-pre}"
: "${BENCH_DATASETS:=/workspace/peasant-labs/bench-datasets/sets}"
: "${BENCH_HARNESS:=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export BENCH_BASE BENCH_DATASETS BENCH_HARNESS
# ------------------------------------------------------------------------------
# usage: push.sh SET BINLABEL RUNIDX

SET=$1; B=$2; I=$3
BIN=$BENCH_BASE/bin/peasant-$B
RUN=$BENCH_BASE/runs/$SET
OUT=$BENCH_BASE/profiles/$SET/$B
mkdir -p "$OUT"
# restore harvested snapshot so variants do not accumulate state
rm -rf "$RUN/data-home" "$RUN/state-home"
cp -a "$RUN/data-home.pristine" "$RUN/data-home"
cp -a "$RUN/state-home.pristine" "$RUN/state-home"
export HOME=$RUN/home XDG_CONFIG_HOME=$RUN/config-home XDG_DATA_HOME=$RUN/data-home XDG_STATE_HOME=$RUN/state-home XDG_CACHE_HOME=$RUN/cache
export PEASANT_CPUPROFILE=$OUT/cpu.$I.pprof PEASANT_HEAPPROFILE=$OUT/allocs.$I.pprof
$BENCH_HARNESS/rtime "$SET/$B/$I" "$BIN" --config "$RUN/config-home/peasant/config.yaml" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
  village push --dry-run --force --non-interactive --json --profile-output $OUT/push-profile.$I.json > $OUT/push.$I.json 2> $OUT/push.$I.err
# do not fail the script on a non-zero push if we still got RTIME; surface it
grep -E "RTIME|LOCALPROF|redaction.apply" $OUT/push.$I.err || true
tail -3 $OUT/push.$I.err || true
