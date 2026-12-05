#!/bin/bash
# usage: push.sh SET BINLABEL RUNIDX
SET=$1; B=$2; I=$3
BIN=/tmp/redprof/bin/peasant-$B
RUN=/tmp/redprof/runs/$SET
OUT=/workspace/peasant-labs/village-post-bottlenecks/redaction-profiles/$SET/$B; mkdir -p $OUT
export HOME=$RUN/home XDG_CONFIG_HOME=$RUN/config-home XDG_DATA_HOME=$RUN/data-home XDG_STATE_HOME=$RUN/state-home XDG_CACHE_HOME=$RUN/cache
export PEASANT_CPUPROFILE=$OUT/cpu.$I.pprof PEASANT_HEAPPROFILE=$OUT/allocs.$I.pprof
/tmp/redprof/rtime "$SET/$B/$I" "$BIN" --config "$RUN/config-home/peasant/config.yaml" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
  village push --dry-run --force --non-interactive --json --profile-output $OUT/push-profile.$I.json > $OUT/push.$I.json 2> $OUT/push.$I.err
grep -E "RTIME|LOCALPROF" $OUT/push.$I.err
