#!/bin/bash
# NEW in bench-handoff. Run any harness script under the box's heavy-job lock (what the Nov-Dec runs did by convention;
# none of the original scripts took the lock themselves).
# usage: run-locked.sh run-large.sh        (BENCH_LOCK defaults to /workspace/peasant-labs/qa-heavy.lock)
LOCK=${BENCH_LOCK:-/workspace/peasant-labs/qa-heavy.lock}
mkdir -p "$(dirname "$LOCK")"; : >> "$LOCK"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
S=$1; shift
exec flock "$LOCK" "$HERE/$S" "$@"
