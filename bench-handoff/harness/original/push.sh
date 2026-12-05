#!/bin/bash
# usage: push.sh SET BINLABEL RUNIDX

SET=$1; B=$2; I=$3
BIN=/tmp/pr68-vs-pre/bin/peasant-$B
RUN=/tmp/pr68-vs-pre/runs/$SET
OUT=/tmp/pr68-vs-pre/profiles/$SET/$B
mkdir -p "$OUT"
# restore harvested snapshot so variants do not accumulate state
rm -rf "$RUN/data-home" "$RUN/state-home"
cp -a "$RUN/data-home.pristine" "$RUN/data-home"
cp -a "$RUN/state-home.pristine" "$RUN/state-home"
export HOME=$RUN/home XDG_CONFIG_HOME=$RUN/config-home XDG_DATA_HOME=$RUN/data-home XDG_STATE_HOME=$RUN/state-home XDG_CACHE_HOME=$RUN/cache
export PEASANT_CPUPROFILE=$OUT/cpu.$I.pprof PEASANT_HEAPPROFILE=$OUT/allocs.$I.pprof
/tmp/pr68-vs-pre/harness/rtime "$SET/$B/$I" "$BIN" --config "$RUN/config-home/peasant/config.yaml" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
  village push --dry-run --force --non-interactive --json --profile-output $OUT/push-profile.$I.json > $OUT/push.$I.json 2> $OUT/push.$I.err
# do not fail the script on a non-zero push if we still got RTIME; surface it
grep -E "RTIME|LOCALPROF|redaction.apply" $OUT/push.$I.err || true
tail -3 $OUT/push.$I.err || true
