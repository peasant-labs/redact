# Handoff: rerun the redact go-re2 benchmark (PR #68 vs v0.1.6) the way it was run on Nov 29 – Dec 1, 2026

Packaged Dec 4, 2026 (America/Cambridge_Bay, MST, UTC-7). On Git this tree lives at `bench-handoff/` in `peasant-labs/redact` on branch `redact-Nick-profiler` (base: redact `main` @ 54fc95c). Paths are env-configurable; `BENCH_HARNESS` defaults to the directory of the script being run, so the harness works from this checkout (or any other copy) without rewriting `/tmp/pr68-vs-pre/harness`. Everything else is Git-independent except the three upstream commits listed in TOOLS.
**No benchmark rerun is authorised by the act of publishing this package.** Clean reruns (redact#115 checklist item) still need Nicholas's explicit yes. `verify.sh` only checks prerequisites. Do not start step 4 onward without that yes.

## 1. Purpose

Compare, on one machine, the same peasant build with two redact engines:

| label | what | peasant | redact |
|---|---|---|---|
| `016` | stdlib `regexp`, control | be2bc57f | d9af602 (v0.1.6) |
| `pr68` | go-re2 default + bounded inputs (PR #68) | be2bc57f | 3e704b5 (PR head on Nov 29; head is now 210d473) |
| `fix*` | PR #68 + ablation hooks `REDACT_MEMO` / `REDACT_NORESIDUE` | be2bc57f | 3e704b5 + patch |
| `016-dump` | corpus-dump build (untimed, set 003 only) | be2bc57f | d9af602 + patch |

Workload: `peasant village push --dry-run --force --non-interactive --json --profile-output …` against synthetic sets 001–007 (14.6 KB … 2.17 GB), isolated HOME/XDG, fake credentials, `village_url=http://127.0.0.1:9` (nothing is sent anywhere). Metric: wall (monotonic), user+sys, peak RSS, `redaction.apply` ms, allocs, and a CPU pprof used to detect VM stalls.

## 2. Layout of this package

```
HANDOFF.md            this file
verify.sh             prerequisite / SHA / patch / dataset-checksum checks only
requirements.txt      python deps (none third-party; see file)
CHECKSUMS.sha256      integrity of every file in this package (verify.sh step 2)
harness/              scripts, edited copies (env-configurable paths); harness/original/ = verbatim copies
  setup.sh push.sh rtime run-all.sh run-large.sh run-fix-large.sh run-007.sh   (the 7 original scripts)
  build-variants.sh run-locked.sh freeze-screen.py dmesg-counts.sh             (NEW, see section 4)
  shas/                 peasant.sha redact-016.sha redact-68.sha as used by run-*.sh (they `cat $BENCH_BASE/*.sha`)
  reference-output/     bench-003-{016,68,68-engine}.txt  (go test output, Nov 29 12:16-12:21)
  original/             all 11 original files from /tmp/pr68-vs-pre/harness/, byte-for-byte
patches/              *.patch (git diff, apply with `git apply`), gomod/ (saved go.mod/go.sum)
datasets/             scripts/generate_bench_datasets.py (+ original/), regenerate.sh, verify_datasets.py, MANIFEST.tsv
reference/            results/ (RESULTS.md timings.tsv freeze-screen.tsv), reports/, run-logs/, oct28-session-harness/  (~212 KB; included)
                      The 3e704b5 source tarball is intentionally not committed (do not vendor a copy of this repo into itself). Fetch the SHA and, if a durable pointer is wanted, tag it — see the TOOLS row for 3e704b5.
```

## 3. TOOLS (versions in use; check with `./verify.sh`)

| item | value used for all recorded runs |
|---|---|
| Go compiler | **go1.27.3 linux/amd64**, `GOTOOLCHAIN=local`, `CGO_ENABLED=0` (confirmed from `go version -m` of the original binaries and the `go=` line in the run logs) |
| peasant module | go 1.25.8 (be2bc57f); for pr68/fix builds the `go` line is bumped to **1.26.0** and `go mod tidy` run (PR #68's floor); adds `github.com/wasilibs/go-re2 v1.13.0 h1:FImemHDWIeNRuDq/o8Vvx0seJ2k7ofloHLt4z0V+eR0=` |
| peasant pin | `be2bc57ff7fffc89303c05acc34a29cce1548d52` (origin/develop tip on 2026-10-28) |
| redact v0.1.6 (016) | `d9af602447149933eb6aefdcc0d8a352c5c6e07d` |
| redact PR #68, benchmarked | `3e704b55b4f572210ec76465378a6bfe3fffed46` (branch `redact-53--refactor--go-re2-default`). **Force-pushed away**: not on any branch. `git fetch origin 3e704b55b4f572210ec76465378a6bfe3fffed46` still worked on Dec 4 2026. Suggested durable tag (do **not** push a tag unless Nicholas approves a tag push separately): `git tag -a bench/pr68-3e704b5 3e704b55b4f572210ec76465378a6bfe3fffed46`. `harness/build-variants.sh` fetches this SHA if the local clone does not already have it. |
| redact PR #68 head now | `210d473138a52c3611e729d95592f1013fcac0a8` (Dec 4). The fix/bench patches also apply cleanly to it (verify.sh prints INFO) but it was NOT benchmarked |
| redact main (Dec 4) | `54fc95c20210343bde7d85ab9ffeca6410a6ac29`; consumers still pin v0.1.6 |
| Python | 3.13.5, stdlib only (`requirements.txt`) |
| other binaries the scripts call | `bash`, `python3`, `go` (also `go tool pprof` in freeze-screen.py), `git`, `tar`, `flock`, `rg` (ripgrep 14.1.1; run-large/run-007/run-fix-large), `free`, `df`, `du`, `awk`, `sed`, `cp`; optional `dmesg`, `jq` 1.7, `sha256sum` |
| box | Debian 13 (trixie), kernel 6.12.113+ (built 2026-11-25), 8 vCPU "Intel Xeon Processor", 15.6 GiB RAM (MemTotal 16,386,416 kB), **no swap**, container/VM with `virtio_balloon` (`systemd-detect-virt`: container-other), root disk /dev/vdc 128 GB, /workspace /dev/vdb 125 GB (10 GB free when packaged) |
| heavy-job lock | `flock /workspace/peasant-labs/qa-heavy.lock` (empty file, box convention; **none of the original scripts took it**, runs were wrapped by the caller). `harness/run-locked.sh <script>` does this |
| disk/RAM budget | all sets: `runs/` 26 GB (007 alone 14 GB), `bin/` 408 MB, `profiles/` 31 MB. Push peak RSS 0.06 – 2.4 GB; harvest peak RSS up to 4.8 GB on 007 (`GOMEMLIMIT=3GiB` is a soft cap) |

## 4. Reproduction, step by step

All paths are env-configurable (defaults are the original values; see section 8). Pick a work dir with ≥ 30 GB free and **no spaces**:

```bash
export BENCH_BASE=/tmp/pr68-vs-pre          # original default; use e.g. $HOME/bench-run on a fresh host
export BENCH_DATASETS=/workspace/peasant-labs/bench-datasets/sets   # original default
cd bench-handoff && ./verify.sh --quick     # step 0: prerequisites (no flag = full sha256 of the 3.7 GB, ~12 s on the reference box with a warm page cache)
```

**Step 1 – datasets (synthetic, deterministic).** Either use the existing 3.7 GB tree (`./verify.sh` checks it against `datasets/MANIFEST.tsv`) or regenerate byte-identically in ~20 s:
```bash
BENCH_E2E_TESTDATA=<peasant checkout>/internal/e2e/testdata datasets/regenerate.sh /scratch/bench   # writes /scratch/bench/sets/001..007, then verifies sha256
export BENCH_DATASETS=/scratch/bench/sets
```
`regenerate.sh` refuses to target `/workspace/peasant-labs/bench-datasets` (the generator `rmtree`s each set). It also performs the manual "move `codex/YYYY` under `codex/sessions/`" step the original session did by hand.

**Step 2 – build the four binaries** (clones peasant/redact if absent, exports the pinned SHAs, applies patches, builds; ~1 min warm cache):
```bash
harness/run-locked.sh build-variants.sh            # -> $BENCH_BASE/src/* and $BENCH_BASE/bin/peasant-{016,016-dump,pr68,fix} + fix* symlinks + *.sha files
```
Equivalent by hand: export peasant@be2bc57f; `git apply patches/peasant-be2bc57f-localprof.patch`; then per variant `go mod edit -replace github.com/peasant-labs/redact=$BENCH_BASE/src/<tree>` with trees `redact-016` (d9af602 + `redact-d9af602-bench-tests.patch`), `redact-016-dump` (d9af602 + `redact-d9af602-dump.patch`), `redact-68` (3e704b5 + `redact-3e704b5-bench-tests.patch`), `redact-68-fix` (3e704b5 + `redact-3e704b5-fix-memo-noresidue.patch`). For `pr68` and `fix` also `go mod edit -go=1.26.0 && go mod tidy`. Build: `CGO_ENABLED=0 GOTOOLCHAIN=local go build -o bin/peasant-X ./cmd/peasant`. The original go.mod directives were exactly `replace github.com/peasant-labs/redact => /tmp/pr68-vs-pre/src/redact-{016,016-dump,68,68-fix}` (`patches/gomod/go.mod.as-built-pr68-fix` is the as-built fix state; a rebuild here produced a byte-identical go.sum and a go.mod identical but for the path).

**Step 3 – (optional) 003 corpus unit benches.** `go test` files `zz_bench_test.go` / `zz_bench_engine_test.go` are added by the `*-bench-tests.patch` files. Original output: `harness/reference-output/bench-003-*.txt`. The exact command line was not saved; reconstructed: `cd src/redact-68 && DUMP=$BENCH_BASE/dumps/003-redacttext.bin go test -run 'ZZBreakdown|ZZEngineBreakdown' -v .` (needs the dump from step 4a).

**Step 4 – run (NOT authorised yet; each is wrapped in the lock).** Record the host first: `harness/dmesg-counts.sh before-<label>` (and again after), `go version`, `nproc`, `free -h`.

* **4a – sets 001–004:** `harness/run-locked.sh run-all.sh`. Harvests 001–004 with `peasant-016` (004 with `GOMEMLIMIT=3GiB`), then 016 and pr68 × 3 runs each, then the fix matrix (fixnone, fixnores, fixmemo, fixboth, fixcache, fixcachenores on 003; fixboth, fixcachenores on 004; 1 run each), then one untimed 003 push with `peasant-016-dump` writing `$BENCH_BASE/dumps/003-redacttext.bin`. Log `$BENCH_BASE/wrapper.log`. Original wall: 33 min (Nov 29 11:48–12:21 AM–PM MST).
* **4b – sets 005, 006:** `BENCH_SETS="005-500mb 006-1gb" harness/run-locked.sh run-large.sh`. Harvest (GOMEMLIMIT=3GiB) + 016 ×3 + pr68 ×3 per set. Log `large.log`. Original: 005 Nov 29 5:31–6:56 PM, 006 Nov 29 7:02 PM – Nov 30 ~6:49 AM (freeze-affected).
* **4c – fix variants on 005, 006:** `BENCH_SETS="005-500mb 006-1gb" harness/run-locked.sh run-fix-large.sh`. fixboth + fixcachenores, 1 run each; needs the pristine snapshots from 4b. Log `fix-large.log`.
* **4d – set 007 (2 GB):** `harness/run-locked.sh run-007.sh`. Harvest 007, 016 ×3, pr68 ×3, then it calls `run-fix-large.sh` (all three sets; skips runs already done). Log `large-007.log`. Original: Nov 30 11:05 AM – Dec 1 10:12 AM wall-clock (inflated by clock jumps; the six monotonic 016/pr68 walls sum to ~4.1 h).

(`run-large.sh` with no `BENCH_SETS` runs 005, 006, 007 in one go. The original session ran 005/006 from it and 007 from `run-007.sh`, which is the same script cut to 007.) Each push restores `data-home.pristine`/`state-home.pristine` first, so variants never accumulate state. Run single pushes by hand with `harness/push.sh <SET> <variant> <N>` (env `REDACT_MEMO=1|2`, `REDACT_NORESIDUE=1` select the ablation; variant names `fixnone fixnores fixmemo fixboth fixcache fixcachenores` all point at `peasant-fix`).

**Step 5 – collect.** Per run, under `$BENCH_BASE/profiles/<set>/<variant>/`: `push.N.err` (lines `RTIME <set>/<variant>/<N> wall= user= sys= rss_kb= exit=`, `LOCALPROF peak_heapinuse= total_alloc= mallocs= numgc= gomaxprocs=`, `redaction.apply total=…ms`), `push.N.json`, `push-profile.N.json` (peasant `--profile-output`), `cpu.N.pprof`, `allocs.N.pprof(.peak)`. `run-large.sh`/`run-007.sh`/`run-fix-large.sh` print `EXTRACT set= variant= run= wall= user= sys= rss_kb= exit= apply_ms= alloc= mallocs=` plus `FINDINGS`, `RULES`, `PROFILE_SESSIONS` (counts only) into the logs; `reference/results/timings.tsv` is the table built from those lines (columns `set variant run wall_s user_s sys_s rss_kb apply_ms total_alloc mallocs`). Harvest lines: `RTIME harvest …` in `runs/<set>/harvest.err`.

**Step 6 – gate every run, then report.** `python3 harness/freeze-screen.py` (default `$BENCH_BASE/profiles`) → table in the format of `reference/results/freeze-screen.tsv`. Only runs with flag `ok` count as clean; rerun anything else (see section 5). Report medians of clean runs only, always with date + repo@sha.

## 5. Measurement definitions and the clean-run gate

* **wall** = `time.monotonic()` around the child in `harness/rtime`. Monotonic: excludes VM suspend but includes in-guest stalls. Wall-clock fields (`date`, profile `startedAt/endedAt/durationMs`, `redaction.apply` totals) can be inflated by clock jumps and **must not be used for timing**.
* **user, sys, rss_kb** = `getrusage(RUSAGE_CHILDREN)` of that one child (so `rtime` must wrap exactly one process).
* **CPU samples** = "Total samples" from `go tool pprof -top cpu.N.pprof` (written by the `zz_localprof.go` hook when `PEASANT_CPUPROFILE` is set).
* **stall ratio** = CPU samples ÷ (user+sys). A healthy run is ≈ 1 (005 016: 0.994–0.996). **Stall = ratio < 0.9** (flag `STALL`); the Dec 1 table also calls < ~0.78 `FREEZE-SEVERE` (heuristic: 0.766 severe, 0.792 stall) and treats 0.9–0.95 as mild (`MILD`; 007 016 run 3 = 0.933 was reported "mild"). The earlier recommendation, **the clean-run gate, is ≥ 0.95** (`ok`). Extra columns: samples ÷ wall, wall ÷ (user+sys) (≫ 1 = time with no CPU), clock duration − monotonic wall (large positive = clock jump).
* **kernel screen** (`harness/dmesg-counts.sh`): counts of `virtio_balloon … Out of puff`, `crng reseeded due to virtual machine fork`, `Failed with result 'watchdog'` and `stalled CPU-bound worker pools`. Take counts before and after each run; any increase in the run window marks it suspect. The Dec 1 screen did this by hand and saved only the counts (in freeze-screen.tsv), no raw dmesg.
* `harness/freeze-screen.py` is a re-implementation (the original script was not saved). Check: run on the box's existing profiles on Dec 4 it reproduced all 24 rows of `reference/results/freeze-screen.tsv` (columns wall…clock_minus_monotonic exactly; flags identical with `MILD` counted as `ok`).

## 6. Expected outputs (reference numbers, not targets)

Wall seconds, median of 3 runs unless noted, reference box, peasant@be2bc57f; 016 = redact@d9af602, pr68 = redact@3e704b5. From `reference/results/RESULTS.md` (generated Nov 29 – Dec 1, 2026).

| set (bytes) | date measured | 016 wall | pr68 wall | note |
|---|---|---|---|---|
| 001-9kb-e2e (14,552) | Nov 29 | 0.083 | 0.127 | pr68 ~1.5× slower on a tiny set |
| 002-1mb (1,086,099) | Nov 29 | 1.994 | 1.376 | 1.45× faster |
| 003-10mb (10,656,749) | Nov 29 | 21.821 | 8.627 | 2.53× faster |
| 004-100mb (105,294,332) | Nov 29 | 285.850 | 60.876 | 4.70× faster |
| 005-500mb (530,689,321) | Nov 29 | 1393.973 | 258.921 | 5.38×; all 6 runs clean (016 ratio 0.994–0.996) |
| 006-1gb (1,084,437,087) | Nov 29–30 | 1831.110 (min 1755.212) | 638.973 (min 373.482) | pr68 runs 2,3 freeze-affected (ratio 0.586/0.641); clean run is 373.482 |
| 007-2gb (2,167,699,498) | Nov 30–Dec 1 | 4272.225 (min 3593.240) | 817.172 (min 712.617) | 4 of 6 runs flagged STALL, 1 mild (016 run 3, 0.933), only pr68 run 2 clean (0.971) |

Same-machine 2026-10-28 baseline for 001–004 (016, redact@d9af602, peasant@be2bc57f): 0.084 / 1.850 / 19.65 / 234.8 s (see `reference/results/RESULTS.md`; its artifacts live outside this package, only its harness is in `reference/oct28-session-harness/`).
Other expected facts: 003 corpus dump (016-dump, Nov 29 12:12, peasant@be2bc57f + redact@d9af602 + dump patch): calls=94243, unique=7846, p50=11, p90=1050, p99=1750, max=1872, 19,540,218 bytes. 007 harvest (Nov 30 11:05, peasant-016): wall 569.831 s, rss 4,829,024 kB, New 197, Errors 0. Sessions total/pushed: 001 6/4, 002 19/6, 003 59/9, 004 108/19, 005 153/33, 006 158/60 (016) or 58 (pr68, fix), 007 197/60. The active rule set differs between engines (finding 1 in RESULTS.md), so finding counts differ; compare timing only.
Original binary sha256 (built Nov 29 11:47 at `/tmp/pr68-vs-pre/src/*`; Go embeds those paths, so rebuilds will not match bit for bit): peasant-016 `09368fe2…`, peasant-016-dump `6fe55425…`, peasant-pr68 `883e6754…`, peasant-fix `545e3071…`.

## 7. Known host-dependence caveats and what is NOT reproducible

* **Host memory pressure / VM freeze (leading explanation, not proven; Dec 4).** On the reference box the 1–2 GB runs hit stalls where CPU time was charged but the profiler saw none of it: 007 runs show 14–52 `virtio_balloon Out of puff`, 1–10 VM-fork messages and systemd watchdog kills inside their windows; every in-process explanation (GC, code path, workload, sampler) was ruled out (reference/reports/stall-investigation-trace-20261204.md). The quiet-box 005 runs were clean. Expect the same on any ballooned VM; a rerun on a quiet, non-ballooned host is the point of the exercise. 007 numbers from the reference box are therefore **upper bounds** for the stalled runs.
* No raw `dmesg` was saved (counts only); dmesg windows were reconstructed to within minutes. The VM/balloon configuration is host-side and not recoverable.
* Wall-clock jumps made `redaction.apply` and profile durations unreliable on 006/007; only the monotonic `RTIME wall` is trustworthy.
* Binaries are not bit-for-bit reproducible (embedded `/tmp/pr68-vs-pre/src` paths, toolchain). Whether rebuilding at the identical default `BENCH_BASE` gives identical bytes was **not tested** (it would overwrite the box's original bins).
* The original `go mod` steps for `peasant-016` were not recorded; the build is inferred from `go version -m` (`replace … => src/redact-016`, redact v0.1.6, go 1.25.8) plus RESULTS.md. The `run-all.sh` fix matrix and the Oct 28 `exp.sh` differ (Oct 28 also ran an `rmain` group at redact 2e404ba; **not re-run in Nov**, not covered here).
* The variance Page (cursor.com canvas d376e458…) that defined the screen was not opened; the screen is re-derived from RESULTS.md finding 16 and verified numerically (section 5).
* `/tmp/pr68-vs-pre/{runs,bin,profiles,dumps}` (26 GB + 0.4 GB + 31 MB + 20 MB) are outputs and are not packaged; the 3.7 GB datasets are not packaged either (regenerate or copy, checksums in `datasets/MANIFEST.tsv`). `dumps/003-redacttext.bin` holds synthetic secret-shaped text and is regenerated by `run-all.sh`.
* `reference/results/make_charts.py` (matplotlib) is not included or needed.
* Upstream drift: PR #68 has moved (210d473). Only 3e704b5 reproduces the numbers above. A source tarball of 3e704b5 is not in this package (it would vendor a copy of redact into itself); fetch the SHA as in the TOOLS table.

## 8. Changes made to the harness scripts (originals in `harness/original/`)

* Added a header to each of `setup.sh push.sh run-all.sh run-large.sh run-fix-large.sh run-007.sh` defining `BENCH_BASE` (default `/tmp/pr68-vs-pre`), `BENCH_DATASETS` (default `/workspace/peasant-labs/bench-datasets/sets`) and `BENCH_HARNESS` (**default changed**: the script's own directory; originally `/tmp/pr68-vs-pre/harness`; identical behaviour if you copy the scripts there) and exporting them.
* Every `/tmp/pr68-vs-pre/...` literal (and `$BASE/harness`) → `$BENCH_BASE/...` / `$BENCH_HARNESS/...`; setup.sh `SETDIR` → `$BENCH_DATASETS/$SET`. In the quoted python heredocs (`extract_one`, 003 dump counter) the base path is read from `os.environ['BENCH_BASE']` (default the original path).
* `run-large.sh` and `run-fix-large.sh`: the set list is `${BENCH_SETS:-005-500mb 006-1gb 007-2gb}` (default unchanged).
* `rtime` is unchanged (byte-identical to the original). `bash -n` passes on all scripts. A plumbing smoke test with a stand-in binary (no peasant run) confirmed that setup.sh/push.sh/run-locked.sh write only under `$BENCH_BASE`.
* `datasets/scripts/generate_bench_datasets.py`: `ROOT`, `E2E` now read `BENCH_DATASETS_ROOT`, `BENCH_E2E_TESTDATA` (defaults = originals), optional `BENCH_ONLY_SETS`, and `ROOT/scripts` is created if missing. Seeds/UUID logic untouched.
* NEW files: `build-variants.sh`, `run-locked.sh`, `freeze-screen.py`, `dmesg-counts.sh`, `datasets/regenerate.sh`, `datasets/verify_datasets.py`, `verify.sh`.

## 9. Datasets: synthetic, deterministic, no real data

`generate_bench_datasets.py` is **fully synthetic and deterministic**: no `random`, no seeds from time; session/file UUIDs come from a fixed integer mix (`new_uuid(seed)`), padding is `"x"*64` blobs, and the "secrets/PII" are 10 hard-coded fake strings (e.g. `AKIAIOSFODNN7EXAMPLE`, `SSN: 078-05-1120`, `…SYNTHETIC…` tokens). It never opens `~/.claude`, `~/.codex`, `~/.cursor`, `~/.grok` (log: `GENERATION-LOG.md`). The one non-generated input is set 001, copied from peasant's `internal/e2e/testdata/{claude,codex,cursor}-fixture`. Proof: a full regeneration on Dec 4 2026 (generator as packaged, peasant develop@a509104 fixtures) reproduced **all 7 sets byte-for-byte** (sha256 of all 762 files vs `MANIFEST.tsv`, per-set MANIFEST.json excluded; 001–004 additionally diffed against the live files before the manifest was built). Only the per-set `MANIFEST.json` differs (embeds `generated_at`, was rewritten by hand in Sep) and is excluded. `MANIFEST.tsv` columns: `set path bytes sha256`; totals match GENERATION-LOG exactly (001 14,552 B/11 files … 007 2,167,699,498 B/218 files, counting MANIFEST.json).
Real data was not involved anywhere in this package; if you ever swap in real transcripts, report counts and masked shapes only and never print values.

## 10. Reusing the same dataset, and the clean-run gate

There is **no random seed** and no `random` module. The generator is a pure function of hard-coded plans, a fixed integer mix for UUIDs (`new_uuid(set_idx * … + file_i)`), and the peasant e2e fixtures for set 001. `datasets/regenerate.sh` followed by `datasets/verify_datasets.py` (or `./verify.sh`) checks the result against `datasets/MANIFEST.tsv` (path, bytes, sha256). A full regeneration on Dec 4 2026 reproduced all 7 sets **byte for byte**. Reuse an existing tree by pointing `BENCH_DATASETS` at it after `./verify.sh` passes, or regenerate into a scratch dir and point there. Do not commit the 3.7 GB data.

**Identical data does not rule out CPU stalls.** The stalls observed on 006/007 were host-dependent (memory balloon / VM freeze on the reference box), not a property of the input. Reusing the same bytes lets you compare like-for-like with the recorded runs; it does not make a run "clean." A run counts as clean only if it passes the gate in section 5:

1. After the pushes, `python3 harness/freeze-screen.py` (reads `$BENCH_BASE/profiles` by default).
2. Keep only rows whose `flag` is `ok` (samples ÷ (user+sys) ≥ 0.95). Treat `STALL` and `FREEZE-SEVERE` as not measuring the code; `MILD` (0.90–0.95) is shown but is not the gate.
3. Also run `harness/dmesg-counts.sh` before and after each run (or set) and discard a window if `puff`, `vmfork`, `watchdog` or `stalled_pools` increased.
4. Prefer a quiet, non-ballooned host. Cite every number with its date and repo@sha.

## 11. Do-not list

Never touch the polyrepo `peasant/develop` worktree or its `bin/`; never upload to hosted village.peasantlabs.org (the harness points at 127.0.0.1:9 and uses `--dry-run`); run heavy steps under the flock; no GitHub writes (pushes, issues, comments, PRs) without Nicholas's explicit approval; no benchmark reruns without his yes; every perf number you cite carries its date and repo@sha, and drop evidence that no longer applies to current main/develop.
