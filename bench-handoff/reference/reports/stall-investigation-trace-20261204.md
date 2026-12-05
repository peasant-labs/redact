# Stall investigation trace: 007 (2 GB) CPU stall and go-re2 variance
Written Dec 4, 2026 (MST, UTC-7). Research only. No runs, code edits or GitHub writes. No dataset values are included.

Source key: **[log]** = timestamp printed in a harness log; **[mtime]** = inferred from file mtime; **[doc]** = stated in RESULTS.md, freeze-screen.tsv or stall-explanation; **[parent]** = stated in the parent chat.
Transcripts: SearchTranscripts returned "no record" for this session, so there is no transcript-level evidence of who typed which command. Shell history has no benchmark, pprof, dmesg or freeze commands. The actor is inferred from the artifact type: harness logs come from background harness runs, and edit scripts/RESULTS edits come from an agent.

| # | When (MST) | Who (inferred) | Action / command | What it showed | Src |
|---|---|---|---|---|---|
| 1 | Nov 29 11:45–11:47 | agent | Pinned SHAs (peasant be2bc57f, redact 016 d9af602, PR68 3e704b5). Built `bin/peasant-016`, `peasant-pr68`, `peasant-fix` (+ symlinks fixboth/fixcachenores/fixmemo/...) | Isolated binaries per variant | mtime |
| 2 | Nov 29 11:48–12:22 | harness (nohup) | Sets 001–004 dry-run pushes with `--profile-output`; 003 RedactText dump; `bench-003-*.txt` harness | Baseline. Findings 1–15: rule set differs (66/56 vs 53/50), 8-way parallel regression, apply_ms > wall on 004 | mtime, doc |
| 3 | Nov 29 17:33 | harness | 005 (500 MB) runs: 016 ×3, pr68 ×3 | 016 samples÷CPU 0.996 on all 3 runs. Later used as the "clean" reference | parent, doc |
| 4 | Nov 29 19:02 | harness | 006 (1 GB) runs: 016 ×3, pr68 ×3 | pr68 runs 2/3 were 639 s vs run 1 at 373 s | parent, doc |
| 5 | Nov 30 ~03:52–04:07 | (kernel) | pr68 006 run 1 ends. `virtio_balloon Out of puff` + VM-fork messages begin ~4:07 | First memory-pressure window, overlapping 006 pr68 runs 2/3 | doc (F17) |
| 6 | Nov 30 05:51 | harness | `large.log` last written (005/006 main runs complete) | | mtime |
| 7 | Nov 30 06:49–07:48 | harness | `fix-large.log`: fixboth and fixcachenores on 005 and 006 | 005 fixboth 451 s (later flagged severe freeze) | log |
| 8 | Nov 30 11:05 | harness | `large-007.log` START: 007 016 ×3, then pr68 ×3 | 016 4343/4272/3593 s; pr68 817/713/931 s; rss ~2.0–2.4 GB | log |
| 9 | Nov 30 11:09–11:11 | agent | timings.tsv/RESULTS.md/comparison.html snapshot (later backed up) | Pre-007 state of the report | mtime |
| 10 | Dec 1 07:17 | harness (likely the routine finish-005-007-go-re2-comparison; not confirmed) | Second START: 007 fixboth, fixcachenores | fixboth 1670 s (user 741, sys 135); fixcachenores 2686 s (sys 427) | log |
| 11 | Dec 1 08:40–09:02 | harness | 007 profiles/runs dirs last written | | mtime |
| 12 | Dec 1 10:12 | harness | END of both logs | Wall-clock span ~23 h for the 007 harness against ~12.9 h uptime: first clue of clock jumps | log, doc |
| 13 | Dec 1 ~10:12–10:45 | agent | Variance analysis (Page d376e458…) defines the screen: pprof sample total ÷ RTIME user+sys (<0.9 = stall), wall÷CPU, samples÷wall, profile durationMs − monotonic wall | Method for flagging | doc (F16) |
| 14 | Dec 1 ~10:45 | agent | Per-run pprof sample totals vs RTIME → `freeze-screen.tsv` (10:46) | 2 severe at 007 (fixboth 0.766, fixcachenores 0.240), 4 stall, 1 mild, 1 clean (pr68 r2 0.971). Also 005 fixboth 0.522, 006 pr68 r2/r3 0.586/0.641 | mtime, doc |
| 15 | Dec 1 ~10:45 | agent | `dmesg` (monotonic) windows reconstructed back from the fixcachenores END + uptime | 14–52 Out of puff and 1–10 VM forks per 007 run; journald/logind/timesyncd watchdog kills; one "stalled CPU-bound worker pools" backtrace in fixboth. Window edges are accurate to a few minutes at best | doc |
| 16 | Dec 1 ~10:45 | agent | Compared profile durationMs vs RTIME monotonic wall | Wall clock ran ahead by 1.5k–15k s on 007 runs. The monotonic clock skips VM suspend, so **VM suspend alone is ruled out** as the source of the timing loss | doc |
| 17 | Dec 1 ~10:45 | agent | Compared pprof hot-function shares between clean and stalled runs (tryBacktrack ~21%, machine.add 15–21%) | Same shares, so **redact code path / different code path ruled out** | doc (stall-explanation) |
| 18 | Dec 1 ~10:45 | agent | Compared GC count, GC-mark CPU, allocs and mallocs | GC count identical, mark CPU within 5 s, allocs within 0.3%. **GC and workload change ruled out** | doc |
| 19 | Dec 1 ~10:45 | agent | Checked 005 016 on a quiet box with the same binary at 0.996 | **Profiler sample loss ruled out** | doc |
| 20 | Dec 1 10:46–10:50 | agent | `edit_results.py`, `make_charts.py`, `edit_html*.py`; backup to `report-backups/pr68-vs-pre-20261201/` (10:48); RESULTS.md F16–F18 and comparison.html updated (10:50) | Findings published. Clean reruns proposed, **not approved** | mtime |
| 21 | Dec 4 01:51 (~2:05 AM per anchor) | agent | Wrote `epic-drafts/stall-explanation-20261204.md` | Ranked causes: whole-guest freeze (strong) > host memory pressure trigger (moderate) > small repeated pauses for the 016 7–16% (moderate–weak; 016 r3 contradicts) > size-dependent reclaim (weak, not excluded) | mtime |
| 22 | Dec 4 afternoon | main agent | ASDSTE breakdown posted in chat: "probably host-dependent, not proven" | Clean 1 GB/2 GB rerun is the open checklist item on redact#115 | parent |

## How the balloon/host freeze became the leading cause
1. Wall÷CPU near 1.0 on the 016 runs (busy, not waiting) plus missing pprof samples means CPU time was charged while the profiler did not see it. That points outside the process.
2. Single long gaps (190–790 s) line up with watchdog kills and Out of puff bursts in the same reconstructed windows.
3. Every in-process explanation (GC, code path, workload, sampler) was eliminated by steps 17–19.
4. The quiet-box 005 runs were clean. All flagged runs ran during the memory-balloon period (the box was at 10–11 GiB used, while the push used under 2.5 GB).

## Gaps
- No transcripts were readable (SearchTranscripts: no record). The routine finish-005-007-go-re2-comparison and its runs were not inspectable from here. The attribution of step 10 is an inference.
- Shell history has no relevant commands. The exact commands come from log formats (`EXTRACT`, `rtime`) and RESULTS, not from history.
- The variance Page was not opened. Its method is known only through F16's citation.
- No goroutine, block or mutex profiles were collected. The dmesg windows are approximate.
- The wall-clock dates of 005/006 starts come from the parent anchors, not from logs. Wall clock was jumping during these runs, so log START/END times are themselves inflated.
- Exact times of steps 13–19 are known only as "~10:45 Dec 1". Their internal order is a logical order, not an observed one.
