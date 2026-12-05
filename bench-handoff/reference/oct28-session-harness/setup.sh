#!/bin/bash
set -e
SET=$1; BIN=${2:-/tmp/redprof/bin/peasant-016}
SETDIR=/workspace/peasant-labs/bench-datasets/sets/$SET
RUN=/tmp/redprof/runs/$SET
rm -rf "$RUN"; mkdir -p "$RUN"/{config-home/peasant,data-home,state-home,src}
# isolated copy of the source trees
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
/tmp/redprof/rtime harvest "$BIN" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" harvest --json --force > "$RUN/harvest.json" 2> "$RUN/harvest.err" || { tail -20 "$RUN/harvest.err"; exit 1; }
tail -2 "$RUN/harvest.err"; ls -la "$RUN/data-home/peasant/"
