# PR #68 vs pre-go-re2 profiling

Visual comparison: [comparison.html](./comparison.html) (same numbers; 006 and 005/006 ablations folded in 2026-11-30 ~11:10 AM PT; **007-2gb folded in 2026-12-01 ~10:50 AM PT**, with freeze screening and two charts). Freeze/variance analysis: https://cursor.com/canvas/store-b68eb5e5-9ad2-4064-8d1d-fad39b48dd40/d376e458-1ef1-4e16-bd55-8da584688a13 . Run-by-run screen: `freeze-screen.tsv`.

Comparison of the last complete pre-go-re2 profiling session with a faithful re-run that swaps only the redact module to PR #68 (go-re2 default + bounded inputs, including the #79 construction-refusal commit).

- New run (001–004): **2026-11-29 11:48 AM–12:21 PM PT (UTC-7)**
- 005-500mb follow-on: **2026-11-29 5:31 PM–6:56:33 PM PT (UTC-7)** (SET DONE 6:56:33 PM PT)
- 006-1gb: harvest **2026-11-29 6:56:33–7:02:23 PM PT**; 016 and pr68 dry-runs **7:02:23 PM PT Nov 29–~6:49 AM PT Nov 30**; fixboth / fixcachenores **6:49:29–7:48:51 AM PT Nov 30**. The main harness log was cut off at the start of pr68 run 3; that run completed (exit 0) and was extracted from its profile files.
- 007-2gb: harvest **11:05:06–11:14:49 AM PT 2026-11-30** (wall **569.831 s**, rss_kb=**4829024**, exit 0); 016 and pr68 dry-runs **11:14:49 AM PT Nov 30–7:17:39 AM PT Dec 1**; fixboth **7:17:40–8:40:45 AM PT Dec 1** and fixcachenores **8:40:45–10:12:11 AM PT Dec 1** (wall-clock stamps; see the clock-jump note in discrepancy 16). `run-007.sh` wrote `END 2026-12-01T10:12:11-07:00`, `SUMMARY push_ok=6 push_fail=0` (016/pr68) and `push_ok=2 push_fail=0` (fix pairs).
- Report written: 2026-11-29 ~12:22 PM PT; updated **2026-11-29 ~7:15 PM PT** with 005; updated **2026-11-30 ~11:10 AM PT** with finished 006 and the 005/006 fixboth and fixcachenores runs; updated **2026-12-01 ~10:50 AM PT** with finished 007 (all four groups) and the freeze screen
- Isolated trees under `/tmp/pr68-vs-pre` (not the polyrepo peasant develop worktree or its `bin/`)
- Heavy steps under `flock /workspace/peasant-labs/qa-heavy.lock`
- Synthetic bench sets only; no secret values in this report
- No pushes, GitHub comments, issue edits, or merges

## Chosen baseline (and why)

**Session:** “Village push: redaction deep dive,” documented in `/workspace/peasant-labs/village-post-bottlenecks/REDACTION.md`

| | |
|---|---|
| Date | **2026-10-28**, America/Vancouver |
| Box | 8 vCPU Xeon, 15.6 GiB RAM, no swap |
| peasant | `be2bc57ff7fffc89303c05acc34a29cce1548d52` (origin/develop tip that day) |
| redact (main subject, **016**) | `d9af602447149933eb6aefdcc0d8a352c5c6e07d` (**v0.1.6**, stdlib `regexp`) |
| Also measured | **rmain** = same peasant, `go mod edit -replace` → redact `2e404ba` (observation API; no-op when unused) |
| Mode | `village push --dry-run --force --non-interactive --json --profile-output`, isolated XDG, fake creds, `village_url=http://127.0.0.1:9` |
| Level | standard |
| Commands | `harness/setup.sh`, `harness/push.sh`, `harness/exp.sh`, `harness/rtime`; micro-harness `DUMP=… redact.test -test.run ZZBreakdown` |
| Artifacts | `village-post-bottlenecks/redaction-profiles/` |

This is the **most recent complete pre-go-re2 session** with numbers, datasets, and experimental groups. It is after peasant #406 (`68deafcc`, 2026-09-14), so it is not the stale 2026-09-21 profile-box run. It predates redact PRs #67/#68 (opened ~2026-11-02) and does not use those heads. The 2026-09-21 “81–95% of push” package was rejected as a baseline because a later complete session exists. The unverified 12–13× / 48.46s→3.64s #57 comment (2026-11-01, no SHA) was not used. A later peasant path change (#794, 2026-10-30) is **not** in this baseline: the re-run pins the same peasant SHA and only replaces redact.

## Datasets

Bench sets **001–004** from `/workspace/peasant-labs/bench-datasets/sets/` (same trees as 2026-10-28), plus later same-machine runs of **005-500mb**, **006-1gb** and **007-2gb** (no 2026-10-28 baseline for 005–007):

| Set | Exact tree bytes (GENERATION-LOG) | Sessions total / pushed | Notes |
|---|---|---|---|
| 001-9kb-e2e | 14,552 B | 6 / 4 | Tiny e2e. Session doc also called this 11.6 KB. |
| 002-1mb | 1,086,099 B | 19 / 6 | Session doc: 1.08 MB |
| 003-10mb | 10,656,749 B | 59 / 9 | Also the RedactText corpus dump. Session doc: 10.6 MB |
| 004-100mb | 105,294,332 B | 108 / 19 | Harvested with `GOMEMLIMIT=3GiB`. Session doc: 105 MB |
| 005-500mb | **530,689,321 B** | **153 / 33** | No Oct 28 baseline. Harvested 2026-11-29 5:31–5:33 PM PT with `GOMEMLIMIT=3GiB`: wall **77.851 s**, rss_kb=**3456544**, Indexed 103, ReminedEvidenceRecords 33. Pushes 5:33–6:56 PM PT. |
| 006-1gb | **1,084,437,087 B** | **158 / 60** (016); pr68 and both fix builds **158 / 58** | No Oct 28 baseline. Harvested 2026-11-29 6:56:33–7:02:23 PM PT with `GOMEMLIMIT=3GiB`: wall **345.687 s**, rss_kb=**4585576** (~4.37 GiB, soft-limit overshoot, exit 0), Indexed 118, ReminedEvidenceRecords 63. |
| 007-2gb | **2,167,699,498 B** | **197 / 60** on every group (all four identical) | No Oct 28 baseline. Harvested 2026-11-30 11:05:06 AM PT with `GOMEMLIMIT=3GiB`: wall **569.831 s**, rss_kb=**4829024** (~4.61 GiB, soft-limit overshoot, exit 0), New 197, Errors 0, Indexed 120, Computed 120, ReminedEvidenceRecords 64. Pushes 11:14:49 AM PT Nov 30–10:12:11 AM PT Dec 1. |

005–007 have no 2026-10-28 historical bar. 007 bytes (2,167,699,498) are the figure supplied by the harness owner for the 007 set; the 197 session rows are from `HARVEST_SESSION_ROWS` in `large-007.log`.

New 003 dump (untimed, instrumented 016, 2026-11-29 12:12 PT, left in `/tmp` only): **calls=94243, unique=7846, p50=11, p90=1050, p99=1750, max=1872** — same call/unique/percentile counts as 2026-10-28. Bytes **19,540,218 vs 19,540,182** (+36).

## Ablation / experimental groups

The original session never used the word “ablation.” These are the groups it actually set up:

| Group | What it is | Original coverage | Re-run |
|---|---|---|---|
| **016** | peasant@be2bc57f + redact v0.1.6 | 3 dry-run pushes each, 001–004 | Yes (same-machine control), plus 005 and 006 |
| **rmain** | same peasant + redact@2e404ba | 1 run each, 001–004; “no difference within noise” | **Not re-run** — the requested swap is PR #68, not 2e404ba |
| **fixnone** | experimental redact + toggles off (control) | 003, 1 run | Yes, hooks applied on PR #68 |
| **fixnores (A)** | `REDACT_NORESIDUE=1` | 003, 1 run | Yes |
| **fixmemo (B)** | `REDACT_MEMO=1` fixed-point memo | 003, 1 run | Yes |
| **fixboth (A+B)** | memo + no residue (`REDACT_MEMO=1 REDACT_NORESIDUE=1`) | 003 and 004, 1 run | Yes, plus 005 and 006 (1 run each, peasant-fix) |
| **fixcache** | `REDACT_MEMO=2` input→output cache | 003, 1 run | Yes |
| **fixcachenores (C)** | cache + no residue (`REDACT_MEMO=2 REDACT_NORESIDUE=1`) | 003 and 004, 1 run | Yes, plus 005 and 006 (1 run each, peasant-fix) |
| **ZZBreakdown harness** | RedactText over the 003 dump; per-rule detect/residue; no-residue; idempotence; 8-way parallel | `harness/bench-003.txt` | Yes, on v0.1.6 and PR #68; plus an engine-lookup supplement on #68 |

The “new” default engine group is **pr68**: same peasant@be2bc57f, `go mod edit -replace` → redact `3e704b55b4f572210ec76465378a6bfe3fffed46` (PR #68 head on 2026-11-29; branch `redact-53--refactor--go-re2-default`). 3 runs each on 001–007. On 005, 006 and 007, only the two requested follow-on groups were added: **fixboth** and **fixcachenores** (1 run each). The rest of the 003 matrix (fixnone, fixnores, fixmemo, fixcache) was not run on 005–007.

## How the re-run was built

- Isolated peasant archive at `be2bc57f`, plus `zz_localprof.go` and `defer stopLocalProf()` in `cmd/peasant` (same hook as 2026-10-28; `/tmp` only).
- **peasant-016** built against local redact@d9af602, `CGO_ENABLED=0`, `GOTOOLCHAIN=local`, **go 1.25.8 module**, compiler **go1.27.3**.
- **peasant-pr68 / peasant-fix** required bumping the isolated peasant `go` line to **1.26.0** and `go mod tidy` (PR #68’s module floor is 1.26.0). Documented as a discrepancy below.
- Commands match `setup.sh` / `push.sh` / `exp.sh` / `rtime`, with output directed at `/tmp/pr68-vs-pre/profiles` so the original `redaction-profiles/` tree was not overwritten. Harvest used peasant-016; 004, 005, 006 and 007 harvests used `GOMEMLIMIT=3GiB`. Data-home was snapshotted and restored before each push.

This box: 8 vCPU Intel Xeon, 15 GiB RAM, no swap — same class as 2026-10-28. Kernel 6.12.113 (2026-11-25).

## Side-by-side: dry-run push wall (seconds)

Medians in parentheses. “2026-10-28 016” is the original session (redact@d9af602). “2026-11-29 016” is the same binary recipe on this box. “2026-11-29 pr68” is peasant@be2bc57f + redact@3e704b5.

| Set | 2026-10-28 016 (r1/r2/r3) | 2026-11-29 016 control | 2026-11-29 pr68 | vs same-machine 016 | vs 2026-10-28 016 |
|---|---|---|---|---|---|
| 001-9kb-e2e | 0.080 / 0.084 / 0.091 (**0.084**) | 0.117 / 0.083 / 0.082 (**0.083**) | 0.127 / 0.133 / 0.126 (**0.127**) | **slower** (~1.5×) | slower |
| 002-1mb | 1.860 / 1.850 / 1.809 (**1.850**) | 1.994 / 2.017 / 1.917 (**1.994**) | 1.359 / 1.424 / 1.376 (**1.376**) | **1.45× faster** | 1.34× faster |
| 003-10mb | 19.93 / 19.65 / 19.51 (**19.65**) | 21.490 / 22.698 / 21.821 (**21.821**) | 8.627 / 9.017 / 8.319 (**8.627**) | **2.53× faster** | 2.28× faster |
| 004-100mb | 241.5 / 234.8 / 230.8 (**234.8**) | 287.251 / 283.423 / 285.850 (**285.850**) | 63.195 / 60.876 / 58.292 (**60.876**) | **4.70× faster** | 3.86× faster |
| 005-500mb | *no Oct 28 baseline* | 1414.457 / 1393.973 / 1393.346 (**1393.973**) | 249.547 / 258.921 / 280.982 (**258.921**) | **5.38× faster** (wall **−81.4%**) | n/a |
| 006-1gb | *no Oct 28 baseline* | 1848.383 / 1755.212 / 1831.110 (**1831.110**; min 1755.212) | 373.482 / 639.325 / 638.973 (**638.973**; min **373.482**) | **2.87× faster** (wall **−65.1%**; median likely pessimistic) | n/a |
| 007-2gb | *no Oct 28 baseline* | 4342.830 / 4272.225 / 3593.240 (**4272.225**; min 3593.240) — runs 1, 2 stall-flagged, run 3 mild | 817.172 / 712.617 / 930.912 (**817.172**; min **712.617**) — runs 1, 3 stall-flagged, run 2 clean | **5.23× faster** by median (wall **−80.9%**); least-stalled pair (016 run 3 vs pr68 run 2) **5.04×** | n/a |

### redaction.apply (ms) and RSS

| Set / group | 2026-10-28 apply ms (r1 or as published) | 2026-11-29 016 apply (r1/r2/r3) | 2026-11-29 pr68 apply | Peak RSS, 2026-11-29 016 vs pr68 |
|---|---|---|---|---|
| 001 | 12 / 10 / 12 | 14 / 16 / 13 | 24 / 31 / 23 | ~57 MB vs ~64 MB |
| 002 | 1459 / 1402 / 1407 | 1595 / 1575 / 1539 | 949 / 984 / 966 | ~69 MB vs ~75 MB |
| 003 | 17463 / 17191 / 17067 | 19104 / 20132 / 19363 | 6087 / 6460 / 5855 | ~109–117 MB vs ~118 MB |
| 004 | 223213 / 217582 / 213933 | 329212 / 263418 / 316760 | 43273 / 42193 / 40804 | ~356–385 MB vs ~353–380 MB |
| 005 | *no Oct 28 baseline* | 1326467 / 1312172 / 1312203 | 172867 / 178517 / 193458 | max **959652 KiB** (937 MB) vs **994644 KiB** (971 MB), **+3.6%** |
| 006 | *no Oct 28 baseline* | 5818264 / 7317676 / 11357742 | 207290 / 227175 / 3071925 | max **1697396 KiB** (1658 MB) vs **1759092 KiB** (1718 MB), **+3.6%** |
| 007 | *no Oct 28 baseline* | 14637055 / 12895403 / 18736490 | 4448436 / 3609058 / 5553076 | max **2252264 KiB** (2199 MB) vs **2418460 KiB** (2362 MB), **+7.4%** |

On 004, same-machine 016 `mallocs` (~40.77 M) match the 2026-10-28 016 run (~40.77 M) and RSS is in the same 350–385 MB band — same work, slower CPU. PR #68 004 `total_alloc` is **higher** (~20.9 GB vs ~17.5 GB) and `mallocs` ~86 M, while wall is much lower.

On 005 (2026-11-29 5:33–6:56 PM PT, peasant@be2bc57f, redact@d9af602 vs 3e704b5), 016 `total_alloc` is ~77.97–78.56 GB with mallocs ~107.53–107.56 M; pr68 is ~88.36–89.33 GB with mallocs ~250.43–250.46 M (~2.33× mallocs). Peak RSS only rises 3.6%. 005 apply times sit under wall on 016 and pr68 (unlike today’s 004 016 apply column). The 005 fixboth apply total (1,935,972 ms) exceeds its 451.408 s wall; use wall.

On 006 (harvest 6:56:33–7:02:23 PM PT Nov 29; pushes through ~6:49 AM PT Nov 30; peasant@be2bc57f, redact@d9af602 vs 3e704b5), 016 `total_alloc` is ~109.69–110.04 GB with mallocs ~170.03–170.05 M; pr68 is ~124.42–124.70 GB with mallocs ~358.63–358.68 M (~2.11× mallocs). Peak RSS only rises 3.6% (1,697,396 → 1,759,092 KiB). Several 006 `redaction.apply` totals exceed wall (016 all three runs; pr68 run 3 3,071,925 ms vs wall 638.973 s). Use wall, not apply_ms.

On 007 (harvest 11:05 AM PT Nov 30; pushes through 10:12:11 AM PT Dec 1, peasant@be2bc57f, redact@d9af602 vs 3e704b5), 016 `total_alloc` is ~220.32–220.94 GB with mallocs ~241.88–241.89 M; pr68 is ~240.69–241.78 GB with mallocs ~511.16–511.19 M (~2.11× mallocs, same ratio as 006). fixboth: 239.42 GB / 395.81 M mallocs; fixcachenores: 239.45 GB / 395.83 M. Peak RSS: 016 max 2252264 KiB, pr68 max 2418460 KiB (+7.4%), fixboth 2363172 KiB, fixcachenores 2117924 KiB. **Every 007 `redaction.apply` total exceeds its wall** on 016 (14,637,055 / 12,895,403 / 18,736,490 ms vs 4342.830 / 4272.225 / 3593.240 s) and on pr68 (4,448,436 / 3,609,058 / 5,553,076 ms vs 817.172 / 712.617 / 930.912 s); fixboth is 3,786,473 ms vs 1669.629 s and fixcachenores 2,314,518 ms vs 2686.362 s. `apply_ms` is wall-clock-based and the box clock jumped during 007 (see discrepancy 16). Use wall (CLOCK_MONOTONIC), not apply_ms.

### Derived throughput (001–007)

Same method on every set: harvest session-row count (the “sessions total” column above; 197 on 007, 158 on 006, 153 on 005, 108 on 004) divided by that set’s median wall, and exact GENERATION-LOG tree bytes / 1,000,000 / median wall. This is **not** pushed-session throughput (006 pushed 60 of 158 on 016 and 58 of 158 on pr68; 005 pushed 33 of 153; 004 pushed 19 of 108). 005–007 have no Oct 28 bar; figures below are today 016 vs pr68 only.

| Set | Sessions / exact bytes | Today 016 median wall | 016 sess/s | 016 MB/s | Today pr68 median wall | pr68 sess/s | pr68 MB/s |
|---|---|---|---|---|---|---|---|
| 001-9kb-e2e | 6 / 14,552 | 0.083 s | 72.3 | 0.175 | 0.127 s | 47.2 | 0.115 |
| 002-1mb | 19 / 1,086,099 | 1.994 s | 9.53 | 0.545 | 1.376 s | 13.8 | 0.789 |
| 003-10mb | 59 / 10,656,749 | 21.821 s | 2.70 | 0.488 | 8.627 s | 6.84 | 1.24 |
| 004-100mb | 108 / 105,294,332 | 285.850 s | 0.378 | 0.368 | 60.876 s | 1.77 | 1.73 |
| 005-500mb | 153 / 530,689,321 | 1393.973 s | **0.110** | **0.381** | 258.921 s | **0.591** | **2.05** |
| 006-1gb | 158 / 1,084,437,087 | 1831.110 s | **0.0863** | **0.592** | 638.973 s | **0.247** | **1.70** |
| 007-2gb | 197 / 2,167,699,498 | 4272.225 s | **0.0461** | **0.507** | 817.172 s | **0.241** | **2.65** |

On 006, pr68 runs 2 and 3 (639.325 s and 638.973 s) were much slower than run 1 (373.482 s) during overnight memory pressure on the box (the kernel logged `virtio_balloon` “Out of puff” and “virtual machine fork” through that window). The median (638.973 s) is therefore likely pessimistic. Using the min instead would be 373.482 s, **4.90×** vs 016 (wall **−79.6%**), 0.423 sess/s, 2.90 MB/s. This report still uses the median as the headline figure, and shows the min alongside it.

007 (pushed rows: 60 of 197 on every group): both 016 and pr68 medians come from stall-flagged runs (016 runs 1–2 and pr68 runs 1 and 3 fall under the 0.9 profile-sample/CPU screen, see discrepancy 16). Least-stalled runs: 016 run 3 = 3593.240 s (0.0548 sess/s, 0.603 MB/s, mild 6.7% stall), pr68 run 2 = 712.617 s (0.276 sess/s, 3.04 MB/s, clean). Min-vs-min ratio is **5.04×**; median-vs-median is **5.23×**.

### Four-group wall, peak RSS, and throughput (005, 006 and 007)

fixboth and fixcachenores are 1 run each (labelled n=1); 016 and pr68 medians are of 3 runs. Throughput uses the same harvest-row and exact-byte method as above. Primary figure is wall, not apply_ms.

| Set / group | Wall (s) | Peak RSS | sess/s | MB/s |
|---|---|---|---|---|
| 005 016 (median n=3) | 1393.973 | max 959652 KiB (937 MB) | 0.110 | 0.381 |
| 005 pr68 (median n=3) | 258.921 | max 994644 KiB (971 MB) | 0.591 | 2.05 |
| 005 fixboth (n=1) | 451.408 | 997652 KiB (974 MB) | 0.339 | 1.18 |
| 005 fixcachenores (n=1) | 224.423 | 904952 KiB (884 MB) | 0.682 | 2.36 |
| 006 016 (median n=3) | 1831.110 (min 1755.212) | max 1697396 KiB (1658 MB) | 0.0863 | 0.592 |
| 006 pr68 (median n=3) | 638.973 (min 373.482) | max 1759092 KiB (1718 MB) | 0.247 | 1.70 |
| 006 fixboth (n=1) | 290.402 | 1691692 KiB (1652 MB) | 0.544 | 3.73 |
| 006 fixcachenores (n=1) | 334.703 | 1592104 KiB (1555 MB) | 0.472 | 3.24 |
| 007 016 (median n=3) | 4272.225 (min 3593.240) | max 2252264 KiB (2199 MB) | 0.0461 | 0.507 |
| 007 pr68 (median n=3) | 817.172 (min 712.617) | max 2418460 KiB (2362 MB) | 0.241 | 2.65 |
| 007 fixboth (n=1) **freeze-affected** | 1669.629 | 2363172 KiB (2308 MB) | 0.118 | 1.30 |
| 007 fixcachenores (n=1) **freeze-affected** | 2686.362 | 2117924 KiB (2068 MB) | 0.0733 | 0.807 |

Flags (details in discrepancy 16 and `freeze-screen.tsv`): **005 fixboth 451.408 s** (~220 s freeze, ~231 s without), **006 pr68 runs 2 and 3** (~257 s and ~190 s freezes; clean run 1 = 373.482 s), **006 016 all runs** (7–13% stall), **007 fixboth and fixcachenores** (severe), **007 016 runs 1–2, pr68 runs 1 and 3** (stall under 0.9), 007 016 run 3 (mild, 0.933). Variance analysis: https://cursor.com/canvas/store-b68eb5e5-9ad2-4064-8d1d-fad39b48dd40/d376e458-1ef1-4e16-bd55-8da584688a13

Findings are **identical across all four groups on 007** (CREDENTIAL 17,958, PATH 252, PII 8,903; no `credit_card` key) and identical to 016 — the `credit_card` over-match seen on 004 and 006 did not appear on 007 (same as 005).

On 005, fixcachenores (224.423 s) is faster than the pr68 median (258.921 s); fixboth (451.408 s, freeze-contaminated) is slower than pr68. On 006, both fix groups beat the pr68 median and also beat pr68’s fastest run (373.482 s). On 007, both fix groups (1669.629 s and 2686.362 s, both severely freeze-affected) are **slower** than the pr68 median (817.172 s) and its fastest run (712.617 s); the 007 fix numbers are not a fair read of the variants (their CPU-profile samples, 671.1 s and 651.6 s, are the same size as pr68's 713–774 s).

## Side-by-side: fix / memo / residue matrix (1 run each)

Wall seconds. Original figures from REDACTION.md §5 / `exp.log` (2026-10-28, stdlib + experimental patch). New figures are the **same env toggles on top of PR #68**.

| Variant | 003 orig | 003 new (PR #68 + hooks) | 004 orig | 004 new (PR #68 + hooks) | 005 new (n=1; no Oct 28) | 006 new (n=1; no Oct 28) | 007 new (n=1; no Oct 28) |
|---|---|---|---|---|---|---|---|
| 016 / pr68 default (3-run median) | 19.5–19.9 | **8.627** (pr68) | 230.8–241.5 | **60.876** (pr68) | **258.921** (pr68) | **638.973** (pr68; min 373.482) | **817.172** (pr68; min 712.617) |
| fixnone (toggles off) | 19.11 | 9.246 | — | — | — | — | — |
| A: no residue | 12.35 (−37%) | 6.394 | — | — | — | — | — |
| B: fixed-point memo | 5.79 (−70%) | 8.123 | — | — | — | — | — |
| A+B (fixboth) | 4.46 (−77%) | 6.466 | **35.77 (−85%)** | **43.277** | **451.408** (freeze-affected) | **290.402** | **1669.629** (freeze-affected) |
| cache (MEMO=2) | 4.83 | 9.042 | — | — | — | — | — |
| C: cache + no residue (fixcachenores) | 3.77 (−81%) | 6.064 | **25.86 (−89%)** | **45.603** | **224.423** | **334.703** | **2686.362** (freeze-affected) |

003 apply ms (new): fixnone 6277, nores 3711, memo 5759, both 3835, cache 6430, cachenores 3587. 004 apply ms (new): A+B 24157, C 25819, vs pr68 default ~42k. 005/006/007 apply totals are recorded in `timings.tsv` but are not used as the headline: 005 fixboth apply (1,935,972 ms) and several 006 apply totals exceed wall.

No-residue still helps on PR #68 (003 9.2s → 6.4s; apply 6.3s → 3.7s). Memo and cache help **much less** than they did on stdlib in 2026-10-28 (see discrepancies). On 005, fixcachenores is faster than the pr68 median but fixboth is slower (freeze-affected). On 006, both fix groups beat the (pessimistic) pr68 median. On 007 both fix groups are slower than pr68, but both runs are severely freeze-affected, so 007 says nothing reliable about the memo/cache variants.

## Side-by-side: 003 RedactText harness

`DUMP` corpus re-captured on 2026-11-29 12:12 PT with peasant-016-dump; counts match 2026-10-28 except +36 bytes. Dates: original 2026-10-28, redact@d9af602; new 2026-11-29 12:14–12:21 PT, redact@d9af602 and @3e704b5.

| Metric | 2026-10-28 016 | 2026-11-29 016 | 2026-11-29 PR #68 (RedactText / engine) |
|---|---|---|---|
| WHOLE RedactText | 16.241 s (1.20 MB/s) | 19.096 s (1.02 MB/s) | **5.637 s (3.47 MB/s)** |
| DETECT_SUM (loop) | 9.090 s, **53** rules | 10.838 s, 53 rules | 15.831 s, **66** rules — but this loop uses `Rule.Pattern` (**stdlib**), not go-re2 |
| ENGINE_DETECT_SUM | n/a | n/a | **2.512 s**, 66 rules, identity `go-re2` |
| RESIDUE_SUM (loop) | 5.981 s, **50** rules | 7.210 s, 50 rules | 6.996 s, **56** rules — also stdlib `Pattern` |
| ENGINE_RESIDUE_SUM | n/a | n/a | **1.989 s**, 56 rules |
| RESIDUE_SCAN_ON_OUTPUT | 6.479 s, 891 warnings | 7.097 s, 884 warnings | **241.408 s**, 884 warnings |
| EXP_A no residue | 10.016 s (−38%) | 11.391 s (59.6% of whole) | 4.497 s (79.8% of whole) — residue ~20% of RedactText, down from 37–40% |
| Idempotence | 0 / 94243 | 0 / 94243 | 0 / 94243 |
| EXP_C parallel 8 | 2.194 s (**7.40×**) | 2.694 s (7.09×) | **13.371 s (0.42×) — slower than serial** |

Raw logs: `bench-003-016.txt`, `bench-003-68.txt`, `bench-003-68-engine.txt` in this directory.

## What changed (concise)

On the publish dry-run path, with peasant held at `be2bc57f`, making go-re2 the default engine (**redact@3e704b5**, PR #68) cuts wall time by about **2.5× on 003, 4.7× on 004, 5.38× on 005, 2.87× on 006, and 5.23× on 007 (median-vs-median; 5.04× least-stalled pair)** versus a same-machine v0.1.6 control (005 wall **1393.973 s → 258.921 s**, **−81.4%**; 006 wall **1831.110 s → 638.973 s**, **−65.1%**, min pr68 **373.482 s**; peak RSS **+3.6%** on both 005 and 006, **+7.4%** on 007; 007 wall **4272.225 s → 817.172 s**, min pr68 **712.617 s**). Versus the 2026-10-28 numbers, 003/004 are about **2.3× / 3.9×** (this box’s 016 control is ~10–20% slower than that day; 005–007 have no Oct 28 baseline). 002 is a milder ~1.45×. 001 is slightly **slower** on PR #68 (go-re2 construction shows up when the work is tiny). CPU profiles move off `regexp` backtracking (~61% cum on 004 016) onto `wasilibs/go-re2` wasm, and JSON/schema work becomes visible. The 003 RedactText harness agrees: 19.1 s → 5.6 s (3.4×) when going through `RedactText`; engine-lookup detect+residue is 2.51 s + 1.99 s versus ~10.8 s + 7.2 s of stdlib-pattern loops.

Residue is still expensive enough that turning it off helps, but it is a smaller *share* of RedactText (~20% vs the old 37–40%). The old “memoize fixed points / cache inputs for −85% e2e” trick does **not** repeat at that scale on PR #68. Several correctness and methodology anomalies are listed below; they do not erase the wall-time win on 003/004/005/006/007, but they mean this is not a pure like-for-like engine swap on an identical rule set. The 006 `credit_card` over-match is the same class already seen on 004 and did not appear on 005 or 007. 007 is finished, but its fix-group runs are severely freeze-affected and its 016/pr68 medians come from stall-flagged runs (discrepancy 16).

## Discrepancies and anomalies

1. **This box’s 016 control is slower than 2026-10-28.** 003 median 21.8 s vs 19.7 s; 004 286 s vs 235 s (~+19–22%). mallocs and RSS on 004 016 still match the old session, so the work is the same; compiler (go1.27.3 vs the 2026-10-28 toolchain), kernel, or machine load likely explain it. Fair speedups use the 2026-11-29 016 column.

2. **PR #68 is not the same rule set as v0.1.6.** The harness sees **66** active detect rules and **56** residue rules on 3e704b5, versus **53 / 50** on d9af602. New names in the 016-vs-68 detect list include `key_name_secret`, `jwk_private_member`, `authorization_token`, `url_query_secret`, `cookie_header`, `curl_user_password`. The new default is “current #68” vs “stdlib v0.1.6,” not an engine-only A/B on frozen rules.

3. **`credit_card` over-matching on 004 and 006 with go-re2, not seen on 003 or 005.** This is a **correctness / parity** anomaly, not just a timing one. Counts only; no matched values are shown.
   - **004:** v0.1.6 (2026-10-28 and today’s control) reports **0** `credit_card` matches and PII **1493**. PR #68 (and the #68 fix variants) report **2653** `credit_card` matches and PII **4146**. Other rule counts on 004 are in lockstep (e.g. email 997, ssn 496).
   - **006:** 016 reports **no** `credit_card` key and PII **6,163**. pr68, fixboth, and fixcachenores all report `credit_card` **2,254** and PII **8,417**. The PII increase is exactly 2,254. Everything else is identical: CREDENTIAL **12,470**, PATH **249**, and the other rule IDs (email 4,096, ssn 2,067, anthropic_key 2,186, and the rest) match across 016 and the go-re2 builds. This is the same `credit_card` over-match class already seen on 004.
   - **005:** the over-match **did not appear**. Today’s 016, pr68, fixboth, and fixcachenores findings are **identical**: CREDENTIAL **9548**, PATH **132**, PII **4728**, and no `credit_card` key. PUSH_SUMMARY is also identical on 005: **new=33, errors=120** (33+120=153 harvest rows). The 120 errors match on both engines, so they are not an engine discrepancy; harvest logged the same class of Cursor stored-content recovery warnings as 004.
   - **007:** the over-match **did not appear** (same as 005). 016, pr68, fixboth and fixcachenores findings are **identical** in all 8 runs: CREDENTIAL **17,958**, PATH **252**, PII **8,903**, no `credit_card` key; rule counts identical (email 5,933, anthropic_key 3,085, aws_access_key 3,003, ssn 2,970, bearer_token 2,970, basic_auth_uri 2,966, github_pat 2,967, private_key_block 2,967, unix_home_path 60, xdg_* 64 each). PUSH_SUMMARY is identical on every 007 run: **new=60, updated=0, skipped=0, errors=137, held=0** (60+137=197 harvest rows). No discrepancy vs 016 on 007.
   - **003:** 0 credit_card hits on both engines.
   - On 006, PUSH_SUMMARY differs by two rows: 016 **new=60, errors=98**; pr68 and both fix builds **new=58, errors=100** (60+98=58+100=158 harvest rows). Same class of two extra errors already noted on 004 pr68 (92 vs 90).

4. **Small count drift on 016 vs 2026-10-28, independent of the engine.** 003 CREDENTIAL 869 vs 866; 004 CREDENTIAL 3036 vs 3042 and `aws_access_key` 500 vs 506. Today’s 016 and pr68 agree with each other on those 016-vs-old deltas, so this is harvest/dataset, not go-re2. The 003 dump is +36 bytes with identical 94243 / 7846 shape. Harvest logged stored-content recovery warnings on some Cursor sessions.

5. **Two extra `push.payload.build` profile errors on 004 PR #68** (92 vs 90). Both 016 runs (old and new) have 89 `push.session.load` + 1 `push.run`. PR #68 adds two payload-build failures (safe profile messages only; contents not inspected).

6. **Memo and input-cache ablations lost most of their e2e leverage.** On 2026-10-28, A+B was 4.46 s on 003 and 35.77 s on 004 (−85%). On PR #68 they are 6.47 s and 43.3 s — faster than today’s pr68 default (8.6 s / 60.9 s) but **slower than the old stdlib+memo numbers**, and memo alone barely beats fixnone (8.12 vs 9.25). Cache+no-residue on 004 is 45.6 s, worse than 2026-10-28’s 25.9 s. Harness idempotence is still 0/94243, so the premise of the memo is intact; the savings no longer dominate wall time. Possible contributors: leftover JSON/schema time, the hook still wrapping only `RedactText`, a larger/faster engine leaving less to skip.

7. **8-way parallel RedactText regresses on go-re2.** Original 7.40× (2.194 s); today’s 016 still 7.09×; PR #68 **0.42×** (13.371 s vs 5.637 s serial). Shared-redactor parallelism looks like a bottleneck under the wasm engine.

8. **`RESIDUE_SCAN_ON_OUTPUT` in the original harness is pathological on PR #68 (241 s vs ~7 s).** The 2026-10-28 test calls `NewResidueDetector()` **once per string** (94243 times). That was cheap with stdlib; on go-re2 each construct recompiles the residue set. This is a harness artefact, not a push-path result. Engine-residue over the same corpus is 1.99 s when the compiled set is reused.

9. **The original per-rule DETECT/RESIDUE loops always use `Rule.Pattern` (stdlib)** even when RedactText is go-re2. On PR #68 those loops are not a picture of the new engine (DETECT_SUM 15.8 s vs engine-lookup 2.5 s). Use `TestZZEngineBreakdown` / WHOLE RedactText for the new engine.

10. **001 is slower with go-re2** (median 127 ms vs 83 ms; apply 23–31 ms vs 13–16 ms; higher RSS and alloc). Consistent with a heavier constructor (wasm/go-re2) when the session work is tiny.

11. **PR #68 allocates more even when it is faster.** 003 total_alloc ~3.16 GB vs ~2.19 GB; 004 ~20.9 GB vs ~17.5 GB; mallocs roughly 2× on 004. On 005, mallocs are ~250.4 M vs ~107.5 M (~2.33×) and total_alloc ~88.4–89.3 GB vs ~78.0–78.6 GB, while peak RSS only rises 3.6% (959652 → 994644 KiB). On 006, mallocs are ~358.63–358.68 M vs ~170.03–170.05 M (~2.11×) and total_alloc ~124.42–124.70 GB vs ~109.69–110.04 GB, while peak RSS again rises only 3.6% (1697396 → 1759092 KiB).

12. **004 016 `redaction.apply` totals can exceed wall** (e.g. r1 apply 329 s vs wall 287 s). 2026-10-28 apply times sat under wall. Treat today’s 004 016 apply column as noisy; wall and mallocs are the stable signals. r2 apply (263 s) also disagrees with r1/r3.

13. **Build/tooling differences vs 2026-10-28:** compiler go1.27.3; isolated pr68 peasant `go` line raised 1.25.8 → 1.26.0 + `go mod tidy`; `CGO_ENABLED=0`; data-home restored before every push (original may have reused a live dir). 003 harvest RSS was **4.03 GB** today vs **1.95 GB** in the session write-up (004 harvest 17.7 s / 1.32 GB with `GOMEMLIMIT=3GiB` is close to the old 16.7 s / 1.35 GB). 005 harvest also used `GOMEMLIMIT=3GiB` and finished in **77.851 s** at rss_kb=**3456544** (~3.30 GiB, a soft-limit overshoot, exit 0). 006 harvest used the same cap and finished in **345.687 s** at rss_kb=**4585576** (~4.37 GiB, also a soft-limit overshoot, exit 0).

16. **007-2gb freeze / clock-jump screen (measured 2026-12-01 ~10:45 AM PT; peasant@be2bc57f, redact d9af602 / 3e704b5).** Method as in the variance analysis (https://cursor.com/canvas/store-b68eb5e5-9ad2-4064-8d1d-fad39b48dd40/d376e458-1ef1-4e16-bd55-8da584688a13): per run, CPU-profile sample total ÷ (RTIME user+sys) under 0.9 is flagged; also wall ÷ (user+sys), samples ÷ wall, kernel `Out of puff` / VM-fork / service-watchdog events, and wall-clock-vs-monotonic drift. Full numbers: `freeze-screen.tsv`.
   - **Severe (freeze-affected):** **fixboth** (wall 1669.629 s, user+sys 876.44 s, samples 671.09 s: samples ÷ CPU 0.766, samples ÷ wall **0.402**, wall ÷ CPU **1.91**, i.e. ~790 s of wall with no CPU; kernel window shows `Showing backtraces of running workers in stalled CPU-bound worker pools` plus a journald watchdog kill, 52 balloon `Out of puff` messages, 3 VM forks) and **fixcachenores** (wall 2686.362 s, user+sys 2716.34 s but samples only 651.58 s: samples ÷ CPU **0.240**, samples ÷ wall **0.243**; sys 426.54 s vs ~77–135 s on the other 007 runs; kernel window shows journald, logind and timesyncd killed by the systemd 3-minute watchdog, 25 `Out of puff`, 1 VM fork). The rusage CPU time on fixcachenores is credited to the process but the profiler saw only a quarter of it, so it is consistent with host-level starvation counted as user/sys; the cause is not provable from the box. Both fix wall times should be treated as **not measuring the variants**.
   - **Stall under the 0.9 screen:** 016 run 1 (4342.830 s, 0.843), 016 run 2 (4272.225 s, 0.835), pr68 run 1 (817.172 s, 0.877), pr68 run 3 (930.912 s, 0.792). **Mild (0.9–0.95):** 016 run 3 (3593.240 s, 0.933). **Clean:** pr68 run 2 (712.617 s, 0.971). The 016 7–16% stall is the same size as 006 016 (0.873–0.924). The 007 medians (016 4272.225 s, pr68 817.172 s) each come from a flagged run.
   - **Kernel evidence, mapped approximately:** `dmesg` is monotonic-time. Run windows were reconstructed backwards from the end of fixcachenores (anchor: current uptime minus wall-clock since `END`, then each run's RTIME wall plus ~16 s harness gap), so window edges are good to a few minutes at best. 007 windows contain 14–52 `virtio_balloon: Out of puff! Can't get 1 pages` messages and 1–10 `random: crng reseeded due to virtual machine fork` events each (016: 51/16/14 puff, 9/7/10 forks; pr68: 47/41/43 puff, 4/4/4 forks; fixboth 52 puff, 3 forks; fixcachenores 25 puff, 1 fork). Service kills for unresponsiveness (systemd watchdog, limit 3 min, `Failed with result 'watchdog'`) mapped into the windows: journald in 016 run 1 and pr68 run 3, journald + the stalled-worker-pool backtrace in fixboth, journald + logind + timesyncd in fixcachenores. `systemd-journal` has no journal files on this box, so `journalctl` is empty; `dmesg` is the only kernel record.
   - **Clock jumps:** wall-clock time advanced far more than CLOCK_MONOTONIC during every 007 run. Profile `durationMs` minus RTIME wall: 016 **12,150 / 10,291 / 15,437 s**, pr68 **6,839 / 6,068 / 6,630 s**, fixboth **3,299 s**, fixcachenores **1,468 s** (005 runs show ~0 except fixboth +1,594 s; 006 shows +1,306 to +12,348 s on 016/pr68 runs, +646 s on fixcachenores, ~0 on fixboth). `uptime` is 12.9 h while the 007 harness has been alive for ~23 h of wall-clock time. The harness `rtime` wrapper uses `time.monotonic()`, and the pprof `Duration` matches it, so the **wall figures in `timings.tsv` are monotonic**. They exclude pause time but include in-guest stalls. `date`-stamped log times, profile `startedAt`/`endedAt`/`durationMs`, and `redaction.apply` totals are wall-clock-based and are inflated (every 007 apply total exceeds its wall). Do not use them for timing.
   - **Not done:** no reruns, no re-harvests, no kills. A clean rerun of 1 GB and 005 fixboth, and now 007 fixboth/fixcachenores, was proposed but is **not approved**.

17. **006 pr68 median is likely pessimistic (freeze-contaminated).** Run 2 had a ~257 s freeze and run 3 a ~190 s freeze (samples ÷ CPU 0.586 and 0.641); the clean run is run 1 = 373.482 s. Also: **005 fixboth 451.408 s** is freeze-affected (~220 s freeze, ~231 s without; samples ÷ CPU 0.522); **006 016** runs show a 7–13% stall (0.873 / 0.924 / 0.887). Runs 2 and 3 took 639.325 s and 638.973 s versus run 1 at 373.482 s. Overnight the box was under memory pressure: the kernel logged `virtio_balloon` “Out of puff! Can’t get 1 pages” and “random: crng reseeded due to virtual machine fork” through that window (from about 4:07 AM PT Nov 30, after pr68 run 1 finished around 3:52 AM, and during runs 2 and 3). This report uses the 3-run median (638.973 s, **−65.1%**, about **2.87×**) and also reports the min (373.482 s).

18. **006 (and 005 fixboth) `redaction.apply` totals can exceed wall**, same class as today’s 004 016 apply column. 006 016 apply is 5,818,264 / 7,317,676 / 11,357,742 ms versus walls 1848.383 / 1755.212 / 1831.110 s; pr68 run 3 apply is 3,071,925 ms versus wall 638.973 s; 005 fixboth apply is 1,935,972 ms versus wall 451.408 s. Use wall, not apply_ms.

14. **rmain was not re-measured.** Original rmain (2e404ba) was already within noise of 016. It is not an ancestor of the #68 comparison.

15. **`make perf --ci` was not part of the 2026-10-28 session** and is still absent on this #68 head; not run.

## Artifact paths

- This report: `/workspace/peasant-labs/reports/pr68-vs-pre-gore2-profiling/RESULTS.md`
- Timings TSV: `timings.tsv` (same directory; 007 rows appended 2026-12-01, original rows unchanged; backup of the pre-007 files in `/workspace/peasant-labs/report-backups/pr68-vs-pre-20261201/`)
- Freeze screen: `freeze-screen.tsv` (005–007, per run)
- Charts: `chart-fixboth.png`, `chart-fixcachenores.png` (also embedded in `comparison.html`)
- Variance analysis Page: https://cursor.com/canvas/store-b68eb5e5-9ad2-4064-8d1d-fad39b48dd40/d376e458-1ef1-4e16-bd55-8da584688a13
- Harness logs: `bench-003-016.txt`, `bench-003-68.txt`, `bench-003-68-engine.txt`
- Original session: `/workspace/peasant-labs/village-post-bottlenecks/REDACTION.md` and `redaction-profiles/`
- New raw profiles, binaries, dumps: `/tmp/pr68-vs-pre/` (dumps stay in `/tmp` because they can contain synthetic secrets; `/tmp/rdp` was not touched)
