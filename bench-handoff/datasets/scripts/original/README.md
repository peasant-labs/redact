# Peasant ingest bench datasets

Synthetic Village upload dry-run datasets for scaled harvest/push profiling.

**Generated:** 2026-09-21 11:04:39 PDT (America/Vancouver / PT)
**Binary:** `/workspace/peasant-labs/polyrepo/peasant/develop/bin/peasant`
**Policy:** Synthetic only. Fake secrets/PII strings included to exercise redaction. **No real** `~/.claude`, `~/.codex`, `~/.cursor`, `~/.grok`, or other user agent dirs were read.

## Summary table

| Set | Target | Actual (du files) | Files | Claude bytes/files | Codex bytes/files | Cursor bytes/files |
|-----|--------|-------------------|-------|--------------------|-------------------|--------------------|
| `001-9kb-e2e` | 8.79 KiB | 14.21 KiB (14,552 B, 162%) | 10 | 4.07 KiB / 3 | 5.82 KiB / 4 | 1.43 KiB / 3 |
| `002-1mb` | 1.00 MiB | 1.04 MiB (1,086,099 B, 104%) | 20 | 435.65 KiB / 8 | 360.54 KiB / 6 | 258.47 KiB / 6 |
| `003-10mb` | 10.00 MiB | 10.16 MiB (10,656,749 B, 102%) | 61 | 4.13 MiB / 11 | 3.51 MiB / 29 | 2.51 MiB / 21 |
| `004-100mb` | 100.00 MiB | 100.42 MiB (105,294,332 B, 100%) | 113 | 40.32 MiB / 24 | 35.02 MiB / 52 | 25.04 MiB / 37 |
| `005-500mb` | 500.00 MiB | 506.10 MiB (530,689,321 B, 101%) | 163 | 205.87 MiB / 43 | 175.13 MiB / 70 | 125.07 MiB / 50 |
| `006-1gb` | 1.00 GiB | 1.01 GiB (1,084,437,087 B, 101%) | 178 | 419.43 MiB / 83 | 358.64 MiB / 55 | 256.08 MiB / 40 |
| `007-2gb` | 2.00 GiB | 2.02 GiB (2,167,699,498 B, 101%) | 217 | 838.07 MiB / 84 | 716.98 MiB / 56 | 512.17 MiB / 77 |

Tolerances: large sets aim for ±15% of target. `001-9kb-e2e` is the copied e2e fixture tree (~9 KiB of JSONL plus small indexes).

## Layout

```text
bench-datasets/
  README.md
  GENERATION-LOG.md
  scripts/generate_bench_datasets.py
  sets/
    <set>/
      MANIFEST.json
      claude-code/          # Claude Code projects root (slug dirs + {uuid}.jsonl + subagents/)
      codex/sessions/       # Codex sessions root (YYYY/MM/DD/rollout-*.jsonl)
      cursor/               # Cursor projects root (.../agent-transcripts/{id}/{id}.jsonl)
```

Harness trees mirror the e2e profile-run source layout from
`profile-run-20260921-105322/config-home/peasant/config.yaml`.

## Per-set source paths

| Set | claude-code | codex | cursor |
|-----|-------------|-------|--------|
| `001-9kb-e2e` | `/workspace/peasant-labs/bench-datasets/sets/001-9kb-e2e/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/001-9kb-e2e/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/001-9kb-e2e/cursor` |
| `002-1mb` | `/workspace/peasant-labs/bench-datasets/sets/002-1mb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/002-1mb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/002-1mb/cursor` |
| `003-10mb` | `/workspace/peasant-labs/bench-datasets/sets/003-10mb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/003-10mb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/003-10mb/cursor` |
| `004-100mb` | `/workspace/peasant-labs/bench-datasets/sets/004-100mb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/004-100mb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/004-100mb/cursor` |
| `005-500mb` | `/workspace/peasant-labs/bench-datasets/sets/005-500mb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/005-500mb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/005-500mb/cursor` |
| `006-1gb` | `/workspace/peasant-labs/bench-datasets/sets/006-1gb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/006-1gb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/006-1gb/cursor` |
| `007-2gb` | `/workspace/peasant-labs/bench-datasets/sets/007-2gb/claude-code` | `/workspace/peasant-labs/bench-datasets/sets/007-2gb/codex/sessions` | `/workspace/peasant-labs/bench-datasets/sets/007-2gb/cursor` |

## Run commands (dry-run ONLY)

Pattern mirrors the e2e profile run: isolated XDG dirs under `bench-runs/<set>/`,
config that points sources at the set paths, then `harvest` + `village push --dry-run`.

Fake credentials are OK (village URL can be unreachable; dry-run should not need a live village).

### 0) Binary

```bash
PEASANT=/workspace/peasant-labs/polyrepo/peasant/develop/bin/peasant
# Rebuild if missing:
#   (cd /workspace/peasant-labs/polyrepo/peasant/develop && go build -o bin/peasant ./cmd/peasant)
test -x "$PEASANT"
```

### 1) Prepare isolated run dir + config for a set

Replace `SET=002-1mb` with any set name from the table.

```bash
SET=002-1mb
DATASETS=/workspace/peasant-labs/bench-datasets
RUN=/workspace/peasant-labs/bench-runs/$SET
SETDIR=$DATASETS/sets/$SET
mkdir -p "$RUN"/{config-home/peasant,data-home,state-home,profiles}

# Mirror profile-run-20260921-105322/config-home/peasant/config.yaml pattern:
cat > "$RUN/config-home/peasant/config.yaml" <<EOF
version: 1
sources:
  claude-code:
    enabled: true
    paths:
      - "$SETDIR/claude-code"
  opencode:
    enabled: false
  pi:
    enabled: false
  codex:
    enabled: true
    paths:
      - "$SETDIR/codex/sessions"
  cursor:
    enabled: true
    paths:
      - "$SETDIR/cursor"
  strike:
    enabled: false
output:
  basePath: "$RUN/data-home/peasant/peasant-sync"
EOF

cat > "$RUN/config-home/peasant/credentials.json" <<'EOF'
{
  "api_key": "peasant_bench_dry_run_key_not_real",
  "key_id": "key_bench_dry_run",
  "user_id": "user_bench_dry_run",
  "username": "bench-dry-run",
  "village_url": "http://127.0.0.1:9"
}
EOF
chmod 600 "$RUN/config-home/peasant/credentials.json"
```

### 2) Harvest (ingest) from the set

```bash
PEASANT=/workspace/peasant-labs/polyrepo/peasant/develop/bin/peasant
"$PEASANT" \
  --config-dir "$RUN/config-home" \
  --data-dir "$RUN/data-home" \
  --state-dir "$RUN/state-home" \
  harvest --json --verbose --force
```

Optional: override a single harness path without editing config:

```bash
"$PEASANT" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
  harvest --source-harness claude-code --source-path "$SETDIR/claude-code" --force --json
```

### 3) Village push dry-run with timing/profile

```bash
"$PEASANT" \
  --config-dir "$RUN/config-home" \
  --data-dir "$RUN/data-home" \
  --state-dir "$RUN/state-home" \
  village push --dry-run --non-interactive --yes --timing --verbose \
  --profile-output "$RUN/profiles/push-profile.json" \
  --profile-trace "$RUN/profiles/push-profile.jsonl"
```

**Dry-run only.** Do not omit `--dry-run` for these bench sets unless you intentionally target a real Village.

### One-liner loop over all sets

```bash
PEASANT=/workspace/peasant-labs/polyrepo/peasant/develop/bin/peasant
DATASETS=/workspace/peasant-labs/bench-datasets
for SET in 001-9kb-e2e 002-1mb 003-10mb 004-100mb 005-500mb 006-1gb 007-2gb; do
  RUN=/workspace/peasant-labs/bench-runs/$SET
  SETDIR=$DATASETS/sets/$SET
  mkdir -p "$RUN"/{config-home/peasant,data-home,state-home,profiles}
  cat > "$RUN/config-home/peasant/config.yaml" <<EOF
version: 1
sources:
  claude-code: {enabled: true, paths: ["$SETDIR/claude-code"]}
  opencode: {enabled: false}
  pi: {enabled: false}
  codex: {enabled: true, paths: ["$SETDIR/codex/sessions"]}
  cursor: {enabled: true, paths: ["$SETDIR/cursor"]}
  strike: {enabled: false}
output:
  basePath: "$RUN/data-home/peasant/peasant-sync"
EOF
  printf '%s\n' '{"api_key":"peasant_bench_dry_run_key_not_real","key_id":"key_bench_dry_run","user_id":"user_bench_dry_run","username":"bench-dry-run","village_url":"http://127.0.0.1:9"}' \
    > "$RUN/config-home/peasant/credentials.json"
  chmod 600 "$RUN/config-home/peasant/credentials.json"
  "$PEASANT" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
    harvest --force --json > "$RUN/profiles/harvest.json" 2> "$RUN/profiles/harvest.stderr"
  "$PEASANT" --config-dir "$RUN/config-home" --data-dir "$RUN/data-home" --state-dir "$RUN/state-home" \
    village push --dry-run --non-interactive --yes --timing \
    --profile-output "$RUN/profiles/push-profile.json" \
    --profile-trace "$RUN/profiles/push-profile.jsonl" \
    > "$RUN/profiles/push.stdout" 2> "$RUN/profiles/push.stderr" || true
  echo "finished $SET"
done
```

## Content notes

- **Harnesses:** Claude Code (jsonl + nested `subagents/`), Codex (`rollout-*.jsonl`), Cursor (`agent-transcripts`).
- **Variation:** mix of few huge files + many medium files; long tool outputs; nested subagents (Claude); fake secrets/PII-looking strings.
- **Regen:** `python3 /workspace/peasant-labs/bench-datasets/scripts/generate_bench_datasets.py`

