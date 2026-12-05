#!/bin/bash
# bench-handoff/verify.sh - PREREQUISITE CHECKS ONLY. Never runs peasant, the harness, or the benchmark.
# Checks: (1) tools, (2) package integrity (CHECKSUMS.sha256), (3) pinned SHAs exist upstream,
#         (4) every patch passes `git apply --check` on a throwaway export of its base SHA,
#         (5) dataset checksums against datasets/MANIFEST.tsv.
# usage: verify.sh [--quick] [--no-datasets] [--no-network]
#   --quick        dataset check compares file lists + sizes only (seconds) instead of sha256 of 3.7 GB
#   --no-datasets  skip check 5 (e.g. on a host that will regenerate them)
#   --no-network   skip checks 3-4 unless BENCH_CLONES already holds clones with the SHAs
# env: BENCH_DATASETS (default /workspace/peasant-labs/bench-datasets/sets), BENCH_CLONES (existing peasant/ + redact/ clones;
#      default: fresh throwaway clones in a temp dir), BENCH_LOCK (default /workspace/peasant-labs/qa-heavy.lock)
# Exit 0 = all required checks passed. Temp dirs are removed on exit. Nothing is written outside $TMP.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
QUICK=; NODS=; NONET=
for a in "$@"; do case $a in --quick) QUICK=--quick;; --no-datasets) NODS=1;; --no-network) NONET=1;; *) echo "unknown arg $a" >&2; exit 2;; esac; done
: "${BENCH_DATASETS:=/workspace/peasant-labs/bench-datasets/sets}"
: "${BENCH_LOCK:=/workspace/peasant-labs/qa-heavy.lock}"
PEASANT_SHA=be2bc57ff7fffc89303c05acc34a29cce1548d52
R016=d9af602447149933eb6aefdcc0d8a352c5c6e07d
R68=3e704b55b4f572210ec76465378a6bfe3fffed46
R68HEAD=210d473138a52c3611e729d95592f1013fcac0a8
RMAIN=54fc95c20210343bde7d85ab9ffeca6410a6ac29
TMP=$(mktemp -d /tmp/bench-handoff-verify.XXXXXX); trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0; WARN=0
ok(){ echo "PASS  $*"; PASS=$((PASS+1)); }
bad(){ echo "FAIL  $*"; FAIL=$((FAIL+1)); }
warn(){ echo "WARN  $*"; WARN=$((WARN+1)); }

echo "== 1. tools =="
for t in git go python3 flock rg tar sha256sum; do command -v $t >/dev/null && ok "$t: $(command -v $t)" || bad "$t not found"; done
command -v dmesg >/dev/null && ok "dmesg present" || warn "dmesg missing (clean-run gate loses its kernel columns)"
if command -v go >/dev/null; then GV=$(go version | awk '{print $3}'); [ "$GV" = go1.27.3 ] && ok "go $GV (version used for every recorded run)" || warn "go $GV; recorded runs used go1.27.3 - record yours, expect different binaries"; fi
python3 -c 'import sys; sys.exit(0 if sys.version_info>=(3,9) else 1)' && ok "python3 $(python3 -V 2>&1 | cut -d' ' -f2) (>=3.9; runs used 3.13.5)" || bad "python3 < 3.9"
echo "     host: $(nproc) vCPU, $(awk '/MemTotal/{printf "%.1f GiB",$2/1048576}' /proc/meminfo) RAM, swap $(awk '/SwapTotal/{printf "%d MiB",$2/1024}' /proc/meminfo), kernel $(uname -r), virt=$(systemd-detect-virt 2>/dev/null || echo unknown)  (reference box: 8 vCPU, 15.6 GiB, no swap, kernel 6.12.113, virtio_balloon)"
[ "$(nproc)" -ge 8 ] || warn "fewer than 8 vCPUs: the 8-way parallel redaction path will behave differently from the recorded runs"
for f in setup.sh push.sh run-all.sh run-large.sh run-fix-large.sh run-007.sh build-variants.sh run-locked.sh dmesg-counts.sh; do bash -n "$HERE/harness/$f" 2>/dev/null && ok "bash -n harness/$f" || bad "bash -n harness/$f"; done
python3 -m py_compile "$HERE/harness/rtime" "$HERE/harness/freeze-screen.py" "$HERE/datasets/scripts/generate_bench_datasets.py" "$HERE/datasets/verify_datasets.py" 2>/dev/null && ok "python files compile" || bad "python files fail to compile"
find "$HERE" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null

echo "== 2. package integrity =="
if (cd "$HERE" && sha256sum --quiet -c CHECKSUMS.sha256 2>/dev/null); then ok "CHECKSUMS.sha256 ($(wc -l < "$HERE/CHECKSUMS.sha256") files unchanged)"; else bad "CHECKSUMS.sha256 mismatch (package files edited after packaging? re-generate only if intended)"; fi

echo "== 3. pinned SHAs =="
CL=${BENCH_CLONES:-}
if [ -z "$CL" ] && [ -z "$NONET" ]; then
  CL=$TMP/clones; mkdir -p "$CL"
  git clone -q https://github.com/peasant-labs/peasant.git "$CL/peasant" 2>/dev/null && git clone -q https://github.com/peasant-labs/redact.git "$CL/redact" 2>/dev/null || { bad "could not clone peasant-labs/{peasant,redact} (network?)"; CL=; }
fi
have(){ git -C "$CL/$1" cat-file -e "$2^{commit}" 2>/dev/null; }
if [ -n "$CL" ] && [ -d "$CL/peasant/.git" ] && [ -d "$CL/redact/.git" ]; then
  # PR #68 was force-pushed; the benchmarked commit 3e704b5 is unreachable from any branch but GitHub still serves it by SHA.
  have redact $R68 || git -C "$CL/redact" fetch -q origin $R68 2>/dev/null
  git -C "$CL/redact" fetch -q origin refs/pull/68/head:refs/remotes/origin/pr68 2>/dev/null
  have peasant $PEASANT_SHA && ok "peasant@${PEASANT_SHA:0:8} exists" || bad "peasant@$PEASANT_SHA missing"
  have redact $R016 && ok "redact@${R016:0:7} (v0.1.6) exists" || bad "redact@$R016 missing"
  have redact $R68 && ok "redact@${R68:0:7} (PR #68 benchmark commit) exists" || bad "redact@$R68 not fetchable - benchmark commit lost upstream; use src snapshot, see HANDOFF.md 'NOT reproducible'"
  have redact $R68HEAD && ok "redact@${R68HEAD:0:7} (PR #68 head Dec 4) exists" || warn "redact@${R68HEAD:0:7} (PR #68 head Dec 4) not found"
  have redact $RMAIN && ok "redact@${RMAIN:0:7} (main Dec 4) exists" || warn "redact@${RMAIN:0:7} (main on Dec 4) not found"
  T=$(git -C "$CL/redact" rev-parse -q --verify 'refs/tags/v0.1.6^{commit}' 2>/dev/null || true)
  [ "$T" = "$R016" ] && ok "tag v0.1.6 -> ${R016:0:7}" || warn "tag v0.1.6 resolves to '${T:-none}' not ${R016:0:7}"
else
  warn "no clones available: SHA and patch checks skipped"
fi

echo "== 4. patch applicability (git apply --check on throwaway exports) =="
if [ -n "$CL" ] && [ -d "$CL/peasant/.git" ]; then
  chk(){ # patchfile repo sha label
    local d; d=$TMP/exp-$(basename "$1" .patch); mkdir -p "$d"
    if have "$2" "$3" && git -C "$CL/$2" archive "$3" | tar -x -C "$d" && (cd "$d" && git apply --check "$HERE/patches/$1" 2>/dev/null); then ok "$1 applies to $2@${3:0:8}"; else bad "$1 does not apply to $2@${3:0:8}"; fi
  }
  chk peasant-be2bc57f-localprof.patch          peasant $PEASANT_SHA
  chk redact-3e704b5-fix-memo-noresidue.patch   redact  $R68
  chk redact-3e704b5-bench-tests.patch          redact  $R68
  chk redact-d9af602-bench-tests.patch          redact  $R016
  chk redact-d9af602-dump.patch                 redact  $R016
  d=$TMP/exp-peasant-be2bc57f-localprof
  [ -d "$d" ] && cmp -s "$d/go.mod" "$HERE/patches/gomod/go.mod.be2bc57f-original" && cmp -s "$d/go.sum" "$HERE/patches/gomod/go.sum.be2bc57f-original" && ok "peasant@be2bc57f go.mod/go.sum == patches/gomod/*.be2bc57f-original" || bad "peasant go.mod/go.sum differ from saved originals"
  # informational: do the fix/bench patches still apply to the moved PR head?
  if have redact $R68HEAD; then d=$TMP/exp-head; mkdir -p $d; git -C "$CL/redact" archive $R68HEAD | tar -x -C $d
    for p in redact-3e704b5-fix-memo-noresidue.patch redact-3e704b5-bench-tests.patch; do (cd $d && git apply --check "$HERE/patches/$p" 2>/dev/null) && echo "INFO  $p also applies to PR head ${R68HEAD:0:7} (not the benchmarked commit)" || echo "INFO  $p does NOT apply to PR head ${R68HEAD:0:7}"; done; fi
fi

echo "== 5. datasets =="
if [ -n "$NODS" ]; then warn "dataset check skipped (--no-datasets)"
elif [ ! -d "$BENCH_DATASETS" ]; then bad "BENCH_DATASETS=$BENCH_DATASETS missing; regenerate with datasets/regenerate.sh (byte-identical, ~20 s) or point BENCH_DATASETS at the sets/ dir"
else
  mkdir -p "$(dirname "$BENCH_LOCK")"; : >> "$BENCH_LOCK" 2>/dev/null
  if [ -n "$QUICK" ]; then python3 "$HERE/datasets/verify_datasets.py" "$BENCH_DATASETS" --quick; else flock "$BENCH_LOCK" python3 "$HERE/datasets/verify_datasets.py" "$BENCH_DATASETS"; fi && ok "datasets match MANIFEST.tsv ($([ -n "$QUICK" ] && echo sizes only || echo sha256))" || bad "datasets do not match MANIFEST.tsv"
fi

echo
echo "SUMMARY pass=$PASS fail=$FAIL warn=$WARN"
[ $FAIL -eq 0 ] && echo "VERIFY: OK" || echo "VERIFY: FAILED"
exit $([ $FAIL -eq 0 ] && echo 0 || echo 1)
