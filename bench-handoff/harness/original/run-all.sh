#!/bin/bash
# Isolated re-run of the 2026-10-28 redaction-profiles session on this box.
# Does not touch polyrepo peasant develop or bin/.
set -u
BASE=/tmp/pr68-vs-pre
LOG=$BASE/wrapper.log
exec > >(tee -a "$LOG") 2>&1
echo "START $(date -Is) ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
echo "peasant=$(cat $BASE/peasant.sha)"
echo "redact016=$(cat $BASE/redact-016.sha)"
echo "redact68=$(cat $BASE/redact-68.sha)"
echo "go=$(go version) nproc=$(nproc)"

ok=0
fail=0
run_push() {
  local set="$1" bin="$2" idx="$3"
  echo "======= PUSH $set/$bin/$idx $(date -Is) ======="
  if /tmp/pr68-vs-pre/harness/push.sh "$set" "$bin" "$idx"; then
    echo "OK $set/$bin/$idx"
    ok=$((ok+1))
  else
    echo "FAIL $set/$bin/$idx rc=$?"
    fail=$((fail+1))
  fi
}

# Harvest 001-004 only (never 005+)
for SET in 001-9kb-e2e 002-1mb 003-10mb 004-100mb; do
  echo "======= HARVEST $SET $(date -Is) ======="
  if /tmp/pr68-vs-pre/harness/setup.sh "$SET" /tmp/pr68-vs-pre/bin/peasant-016; then
    echo "HARVEST_OK $SET"
  else
    echo "HARVEST_FAIL $SET"; exit 1
  fi
done

# Same-machine 016 control and PR 68, 3 runs each, sets 001-004
for SET in 001-9kb-e2e 002-1mb 003-10mb 004-100mb; do
  for B in 016 pr68; do
    for I in 1 2 3; do
      run_push "$SET" "$B" "$I"
    done
  done
done

# Original fix-matrix (1 run each), now on PR 68 + the same env toggles
echo "======= FIX MATRIX $(date -Is) ======="
run_push 003-10mb fixnone 1
REDACT_NORESIDUE=1 run_push 003-10mb fixnores 1
REDACT_MEMO=1 run_push 003-10mb fixmemo 1
REDACT_MEMO=1 REDACT_NORESIDUE=1 run_push 003-10mb fixboth 1
REDACT_MEMO=2 run_push 003-10mb fixcache 1
REDACT_MEMO=2 REDACT_NORESIDUE=1 run_push 003-10mb fixcachenores 1
REDACT_MEMO=1 REDACT_NORESIDUE=1 run_push 004-100mb fixboth 1
REDACT_MEMO=2 REDACT_NORESIDUE=1 run_push 004-100mb fixcachenores 1

echo "======= CORPUS DUMP 003 (untimed, 016-dump) $(date -Is) ======="
# One untimed 003 push with dump hook. Output stays under /tmp (may contain synthetic secrets).
DUMP=/tmp/pr68-vs-pre/dumps/003-redacttext.bin
rm -f "$DUMP"
# temporarily point BIN peasant-016-dump
ln -sfn peasant-016-dump /tmp/pr68-vs-pre/bin/peasant-dump003
# use push.sh with a custom bin name by copying hook... easier to inline
SET=003-10mb
RUN=/tmp/pr68-vs-pre/runs/$SET
rm -rf "$RUN/data-home" "$RUN/state-home"
cp -a "$RUN/data-home.pristine" "$RUN/data-home"
cp -a "$RUN/state-home.pristine" "$RUN/state-home"
export HOME=$RUN/home XDG_CONFIG_HOME=$RUN/config-home XDG_DATA_HOME=$RUN/data-home XDG_STATE_HOME=$RUN/state-home XDG_CACHE_HOME=$RUN/cache
export REDACT_DUMP=$DUMP
/tmp/pr68-vs-pre/harness/rtime dump003 /tmp/pr68-vs-pre/bin/peasant-016-dump \
  --config "$RUN/config-home/peasant/config.yaml" --config-dir "$RUN/config-home" \
  --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
  village push --dry-run --force --non-interactive --json --profile-output /tmp/pr68-vs-pre/dumps/push-profile-dump.json \
  > /tmp/pr68-vs-pre/dumps/push.json 2> /tmp/pr68-vs-pre/dumps/push.err || true
unset REDACT_DUMP
ls -l "$DUMP" || echo 'NO_DUMP'
# count records without printing content
python3 - <<'PY'
import os,struct,sys
p='/tmp/pr68-vs-pre/dumps/003-redacttext.bin'
if not os.path.exists(p) or os.path.getsize(p)==0:
    print('DUMP empty or missing'); sys.exit(0)
n=b=0
with open(p,'rb') as f:
    data=f.read()
i=0
while i+4<=len(data):
    ln=struct.unpack_from('<I',data,i)[0]
    i+=4+ln; n+=1; b+=ln
print(f'DUMP records={n} bytes={b} file={os.path.getsize(p)}')
PY

echo "SUMMARY push_ok=$ok push_fail=$fail"
echo "END $(date -Is) ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
