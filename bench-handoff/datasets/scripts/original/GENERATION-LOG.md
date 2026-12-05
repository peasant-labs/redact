# GENERATION-LOG

**When:** 2026-09-21 11:04:39 PDT (PT / America/Vancouver)
**Agent:** Grok Bot executor on shared box
**Disk before/after:** ~109G free → ~105G free after ~3.8GiB written

## Safety

- Did **NOT** read `~/.claude`, `~/.codex`, `~/.cursor`, `~/.grok`, or any real user agent home dirs.
- Tiny set copied from polyrepo e2e testdata only:
  `/workspace/peasant-labs/polyrepo/peasant/develop/internal/e2e/testdata/{claude,codex,cursor}-fixture`
- Larger sets generated synthetically via `scripts/generate_bench_datasets.py` (streaming JSONL).
- Fake credential-like / PII-like strings embedded deliberately for redaction stress tests.

## What was done

1. Inspected e2e fixture shapes + `profile-run-20260921-105322/config-home/peasant/config.yaml` for source path pattern.
2. Wrote streaming generator (Claude / Codex / Cursor trees; optional nested Claude subagents).
3. Generated sets 001–007 under `sets/`.
4. Normalized Codex trees so all sets use `codex/sessions/YYYY/MM/DD/rollout-*.jsonl`.
5. Wrote per-set `MANIFEST.json` (paths, sizes, harness, totals, recommended source_paths).
6. Wrote this log + `README.md` with summary table and dry-run commands.

## Final measured sizes

| set | target | du (bytes) | files | claude B/n | codex B/n | cursor B/n |
|-----|--------|------------|-------|------------|-----------|------------|
| 001-9kb-e2e | 9000 | 14552 | 10 | 4163/3 | 5958/4 | 1469/3 |
| 002-1mb | 1048576 | 1086099 | 20 | 446107/8 | 369188/6 | 264669/6 |
| 003-10mb | 10485760 | 10656749 | 61 | 4332862/11 | 3676689/29 | 2629895/21 |
| 004-100mb | 104857600 | 105294332 | 113 | 42280211/24 | 36721642/52 | 26261043/37 |
| 005-500mb | 524288000 | 530689321 | 163 | 215866314/43 | 183633504/70 | 131144495/50 |
| 006-1gb | 1073741824 | 1084437087 | 178 | 439799070/83 | 376066116/55 | 268523436/40 |
| 007-2gb | 2147483648 | 2167699498 | 217 | 878782498/84 | 751807679/56 | 537049201/77 |

## Path confirmation

Only these trees were used as inputs:
- `/workspace/peasant-labs/polyrepo/peasant/develop/internal/e2e/testdata/` (read)
- `/workspace/peasant-labs/profile-run-20260921-105322/config-home/peasant/config.yaml` (read)
- `/workspace/peasant-labs/bench-datasets/` (write)

No home-directory agent session stores were opened.

