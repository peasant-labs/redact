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
set -e
SET=$1; BIN=${2:-$BENCH_BASE/bin/peasant-016}
SETDIR=$BENCH_DATASETS/$SET
RUN=$BENCH_BASE/runs/$SET
rm -rf "$RUN"; mkdir -p "$RUN"/{config-home/peasant,data-home,state-home,src}
cp -a "$SETDIR/claude-code" "$SETDIR/codex" "$SETDIR/cursor" "$RUN/src/"
cat > "$RUN/config-home/peasant/config.yaml" <<EOC
version: 1
sources:
  claude-code:
    enabled: true
    paths:
      - "$RUN/src/claude-code"
  opencode:
    enabled: false
  pi:
    enabled: false
  codex:
    enabled: true
    paths:
      - "$RUN/src/codex/sessions"
  cursor:
    enabled: true
    paths:
      - "$RUN/src/cursor"
  strike:
    enabled: false
output:
  basePath: "$RUN/data-home/peasant/peasant-sync"
EOC
cat > "$RUN/config-home/peasant/credentials.json" <<'EOC'
{"api_key":"peasant_bench_dry_run_key_not_real","key_id":"key_bench_dry_run","user_id":"user_bench_dry_run","username":"bench-dry-run","village_url":"http://127.0.0.1:9"}
EOC
chmod 600 "$RUN/config-home/peasant/credentials.json"
export HOME=$RUN/home XDG_CONFIG_HOME=$RUN/config-home XDG_DATA_HOME=$RUN/data-home XDG_STATE_HOME=$RUN/state-home XDG_CACHE_HOME=$RUN/cache
mkdir -p $HOME
# 004 was harvested with GOMEMLIMIT=3GiB in the original session.
# 005-007 use the same cap when the caller has not already set GOMEMLIMIT.
if [ "$SET" = "004-100mb" ] || [ "$SET" = "005-500mb" ] || [ "$SET" = "006-1gb" ] || [ "$SET" = "007-2gb" ]; then
  export GOMEMLIMIT="${GOMEMLIMIT:-3GiB}"
fi
$BENCH_HARNESS/rtime harvest "$BIN" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" harvest --json --force > "$RUN/harvest.json" 2> "$RUN/harvest.err" || { tail -20 "$RUN/harvest.err"; exit 1; }
# snapshot so later pushes start from the same harvested DB
cp -a "$RUN/data-home" "$RUN/data-home.pristine"
cp -a "$RUN/state-home" "$RUN/state-home.pristine"
tail -5 "$RUN/harvest.err"
ls -la "$RUN/data-home/peasant/"
