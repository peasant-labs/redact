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
# 005-007 isolated dry-run comparison. Does not touch polyrepo develop or bin/.
# Does not overwrite 001-004 timings. Large artifacts stay under /tmp.
set -u
BASE=$BENCH_BASE
LOG=$BASE/large.log
exec > >(tee -a "$LOG") 2>&1
echo "START $(date -Is) ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
echo "peasant=$(cat $BASE/peasant.sha)"
echo "redact016=$(cat $BASE/redact-016.sha)"
echo "redact68=$(cat $BASE/redact-68.sha)"
echo "go=$(go version 2>/dev/null || true) nproc=$(nproc)"
free -h | sed -n '1,2p'
df -h / /workspace | tail -n +1

ok=0
fail=0
run_push() {
  local set="$1" bin="$2" idx="$3"
  echo "======= PUSH $set/$bin/$idx $(date -Is) ======="
  free -h | sed -n '2p'
  df -h / /workspace | awk 'NR==1||NR>1{print}'
  if $BENCH_HARNESS/push.sh "$set" "$bin" "$idx"; then
    echo "OK $set/$bin/$idx"
    ok=$((ok+1))
  else
    local rc=$?
    echo "FAIL $set/$bin/$idx rc=$rc"
    fail=$((fail+1))
    return $rc
  fi
}

extract_one() {
  python3 - "$1" "$2" "$3" <<'PY'
import os; BB=os.environ.get('BENCH_BASE','/tmp/pr68-vs-pre')
import json,re,sys
from pathlib import Path
setname, variant, idx = sys.argv[1], sys.argv[2], sys.argv[3]
err = Path(f'{BB}/profiles/{setname}/{variant}/push.{idx}.err')
prof = Path(f'{BB}/profiles/{setname}/{variant}/push-profile.{idx}.json')
push = Path(f'{BB}/profiles/{setname}/{variant}/push.{idx}.json')
t = err.read_text(errors='replace') if err.exists() else ''
r = re.search(r'RTIME \S+ wall=([0-9.]+) user=([0-9.]+) sys=([0-9.]+) rss_kb=([0-9]+)(?: exit=([0-9-]+))?', t)
a = re.search(r'redaction\.apply\s+total=([0-9.]+)ms', t)
loc = re.search(r'LOCALPROF total_alloc=([0-9]+) mallocs=([0-9]+)', t)
print(f"EXTRACT set={setname} variant={variant} run={idx} "
      f"wall={r.group(1) if r else ''} user={r.group(2) if r else ''} sys={r.group(3) if r else ''} "
      f"rss_kb={r.group(4) if r else ''} exit={r.group(5) if r and r.group(5) else ''} "
      f"apply_ms={a.group(1) if a else ''} alloc={loc.group(1) if loc else ''} mallocs={loc.group(2) if loc else ''}")
cats = rules = sess = new = errors = None
if prof.exists():
    d = json.loads(prof.read_text())
    red = d.get('redaction') or {}
    cats = red.get('findingsByCategory') or {}
    rules = red.get('rulesMatched') or {}
    sess = (d.get('run') or {}).get('sessionCount')
    print('FINDINGS', json.dumps(cats, sort_keys=True))
    # counts only, no matched text
    print('RULES', json.dumps({k: int(v) for k,v in rules.items()}, sort_keys=True))
    print('PROFILE_SESSIONS', sess)
if push.exists():
    raw = push.read_text(errors='replace')
    # skip the "Dry run" banner if present
    i = raw.find('{')
    if i>=0:
        try:
            j=json.loads(raw[i:])
            print('PUSH_SUMMARY', json.dumps({k:j.get(k) for k in ('new','updated','skipped','errors','held')}))
        except Exception as e:
            print('PUSH_JSON_PARSE', type(e).__name__)
PY
}

for SET in ${BENCH_SETS:-005-500mb 006-1gb 007-2gb}; do
  echo "======= HARVEST $SET $(date -Is) ======="
  echo "mem before harvest:"
  free -h | sed -n '2p'
  df -h / /tmp /workspace
  # Same harvest memory cap as 004 (GOMEMLIMIT=3GiB). Unset after harvest so pushes are uncapped, like 001-004.
  export GOMEMLIMIT=3GiB
  if $BENCH_HARNESS/setup.sh "$SET" $BENCH_BASE/bin/peasant-016; then
    unset GOMEMLIMIT
    echo "HARVEST_OK $SET"
    rg -n 'RTIME' "$BENCH_BASE/runs/$SET/harvest.err" || true
    du -sh "$BENCH_BASE/runs/$SET" "$BENCH_BASE/runs/$SET/data-home" "$BENCH_BASE/runs/$SET/data-home.pristine" "$BENCH_BASE/runs/$SET/src" 2>/dev/null
    python3 - <<PY
import json
from pathlib import Path
p=Path('$BENCH_BASE/runs/$SET/harvest.json')
d=json.loads(p.read_text())
s=d.get('summary') or {}
# counts only
print('HARVEST_SUMMARY', {k:s.get(k) for k in ('New','Updated','Unchanged','Active','Errors','Indexed','Computed','ReminedEvidenceRecords')})
print('HARVEST_SESSION_ROWS', len(d.get('sessions') or []))
PY
  else
    unset GOMEMLIMIT
    echo "HARVEST_FAIL $SET"
    echo "mem after failed harvest:"
    free -h | sed -n '2p'
    df -h / /workspace
    tail -30 "$BENCH_BASE/runs/$SET/harvest.err" 2>/dev/null || true
    continue
  fi

  for B in 016 pr68; do
    for I in 1 2 3; do
      if ! run_push "$SET" "$B" "$I"; then
        echo "PUSH_STOPPED $SET/$B/$I — recording what we have and continuing"
      fi
      extract_one "$SET" "$B" "$I"
      echo "mem/disk after $SET/$B/$I:"
      free -h | sed -n '2p'
      df -h / /workspace | tail -2
    done
  done

  echo "======= SET DONE $SET $(date -Is) ======="
  du -sh $BENCH_BASE/runs/$SET $BENCH_BASE/profiles/$SET 2>/dev/null
done

echo "SUMMARY push_ok=$ok push_fail=$fail"
echo "END $(date -Is) ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
