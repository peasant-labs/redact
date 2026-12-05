#!/bin/bash
# Regenerate the synthetic bench sets into a SCRATCH dir and verify them against MANIFEST.tsv.
# usage: regenerate.sh OUT_ROOT [set,set,...]      e.g.  regenerate.sh /scratch/bench 001-9kb-e2e,002-1mb
# OUT_ROOT/sets/<set> is created. NEVER pass the real /workspace/peasant-labs/bench-datasets:
# the generator rmtree()s each set it writes.
# Needs the e2e fixtures (set 001 only): BENCH_E2E_TESTDATA = <peasant checkout>/internal/e2e/testdata
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OUT=${1:?usage: regenerate.sh OUT_ROOT [sets]}
ONLY=${2:-}
if [ "$(realpath -m "$OUT")" = "/workspace/peasant-labs/bench-datasets" ]; then echo "refusing to overwrite the real bench-datasets dir" >&2; exit 2; fi
export BENCH_DATASETS_ROOT=$OUT BENCH_ONLY_SETS=$ONLY
: "${BENCH_E2E_TESTDATA:?set BENCH_E2E_TESTDATA to <peasant checkout>/internal/e2e/testdata (needed for set 001; the claude-, codex- and cursor-fixture dirs are byte-identical in peasant@be2bc57f and in the Dec 4 develop worktree a509104)}"
export BENCH_E2E_TESTDATA
python3 "$HERE/scripts/generate_bench_datasets.py"
# Manual step 4 of the original Sep 21 run ("normalize Codex trees"): the generator writes
# codex/YYYY/MM/DD/..., the harness config expects codex/sessions/YYYY/MM/DD/...
for c in "$OUT"/sets/*/codex; do
  [ -d "$c" ] || continue
  mkdir -p "$c/sessions"
  for y in "$c"/[0-9][0-9][0-9][0-9]; do [ -d "$y" ] && mv "$y" "$c/sessions/"; done
done
python3 "$HERE/verify_datasets.py" "$OUT/sets" ${ONLY:+--sets "$ONLY"}
