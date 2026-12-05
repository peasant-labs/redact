#!/bin/bash
# NEW in bench-handoff (the original build was done by hand; its recipe is reconstructed from
# `go version -m` of the original binaries and RESULTS.md "How the re-run was built").
# Builds src trees + binaries under $BENCH_BASE:  src/{peasant,redact-016,redact-016-dump,redact-68,redact-68-fix}, bin/peasant-{016,016-dump,pr68,fix} (+ variant symlinks).
# Inputs: git clones (full history) of peasant and redact; BENCH_CLONES=<dir containing peasant/ and redact/>.
# Fetches nothing by itself except `git fetch origin 3e704b5...` when that commit is missing locally
# (PR #68 was force-pushed; GitHub still serves 3e704b5 by SHA, verified Dec 4 2026).
# usage: build-variants.sh [variant ...]    variants: 016 016-dump pr68 fix   (default: all)
# Heavy (compiles go-re2/wazero): run via run-locked.sh.
set -euo pipefail
: "${BENCH_BASE:=/tmp/pr68-vs-pre}"
: "${BENCH_CLONES:=$BENCH_BASE/git}"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PATCHES=${BENCH_PATCHES:-$HERE/../patches}
PEASANT_SHA=be2bc57ff7fffc89303c05acc34a29cce1548d52
R016=d9af602447149933eb6aefdcc0d8a352c5c6e07d
R68=3e704b55b4f572210ec76465378a6bfe3fffed46
SRC=$BENCH_BASE/src; BIN=$BENCH_BASE/bin
mkdir -p "$SRC" "$BIN"
[ -d "$BENCH_CLONES/peasant/.git" ] || git clone -q https://github.com/peasant-labs/peasant.git "$BENCH_CLONES/peasant"
[ -d "$BENCH_CLONES/redact/.git" ]  || git clone -q https://github.com/peasant-labs/redact.git  "$BENCH_CLONES/redact"
git -C "$BENCH_CLONES/redact" cat-file -e "$R68^{commit}" 2>/dev/null || git -C "$BENCH_CLONES/redact" fetch -q origin "$R68"
git -C "$BENCH_CLONES/peasant" cat-file -e "$PEASANT_SHA^{commit}"
export_tree(){ # repo sha dest patch...
  local repo=$1 sha=$2 dest=$3; shift 3
  rm -rf "$dest"; mkdir -p "$dest"
  git -C "$BENCH_CLONES/$repo" archive "$sha" | tar -x -C "$dest"
  for p in "$@"; do (cd "$dest" && git apply "$PATCHES/$p"); done   # git apply works outside a repo
}
printf '%s\n' "$PEASANT_SHA" > "$BENCH_BASE/peasant.sha"; printf '%s\n' "$R016" > "$BENCH_BASE/redact-016.sha"; printf '%s\n' "$R68" > "$BENCH_BASE/redact-68.sha"
VARS=("$@"); [ ${#VARS[@]} -eq 0 ] && VARS=(016 016-dump pr68 fix)
sel(){ local v; for v in "${VARS[@]}"; do [ "$v" = "$1" ] && return 0; done; return 1; }

# redact trees (same layout as /tmp/pr68-vs-pre/src in the original run)
sel 016      && export_tree redact "$R016" "$SRC/redact-016"      redact-d9af602-bench-tests.patch
sel 016-dump && export_tree redact "$R016" "$SRC/redact-016-dump" redact-d9af602-dump.patch
sel pr68     && export_tree redact "$R68"  "$SRC/redact-68"       redact-3e704b5-bench-tests.patch
sel fix      && export_tree redact "$R68"  "$SRC/redact-68-fix"   redact-3e704b5-fix-memo-noresidue.patch

build(){ # out-name redact-tree-name go-line(or "")
  local out=$1 rt=$2 goline=$3
  export_tree peasant "$PEASANT_SHA" "$SRC/peasant" peasant-be2bc57f-localprof.patch   # fresh tree, go.mod = original (go 1.25.8, redact v0.1.6)
  cp "$SRC/peasant/go.mod" "$SRC/peasant/go.mod.orig"; cp "$SRC/peasant/go.sum" "$SRC/peasant/go.sum.orig"
  ( cd "$SRC/peasant"
    go mod edit -replace "github.com/peasant-labs/redact=$SRC/$rt"
    # pr68/fix: PR #68's module floor is go 1.26.0; the original bumped the isolated peasant go line then ran go mod tidy
    [ -n "$goline" ] && { go mod edit -go="$goline"; GOTOOLCHAIN=local GOFLAGS=-mod=mod go mod tidy; }
    CGO_ENABLED=0 GOTOOLCHAIN=local go build -o "$BIN/$out" ./cmd/peasant )
  echo "built $BIN/$out  sha256=$(sha256sum "$BIN/$out" | cut -c1-16)  $(go version -m "$BIN/$out" | grep -E '=>|go-re2' | tr -s '\t ' ' ' | tr '\n' ';')"
}
sel 016      && build peasant-016      redact-016      ""
sel 016-dump && build peasant-016-dump redact-016-dump ""
sel pr68     && build peasant-pr68     redact-68       "1.26.0"
if sel fix; then
  build peasant-fix redact-68-fix "1.26.0"
  for v in fixnone fixnores fixmemo fixboth fixcache fixcachenores; do ln -sfn peasant-fix "$BIN/peasant-$v"; done
fi
ln -sfn peasant-016-dump "$BIN/peasant-dump003" 2>/dev/null || true
