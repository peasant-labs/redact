# Can the redact go-re2 benchmark (PR #68 vs 016, sets 005/006/007) be rerun elsewhere from Git alone?

Checked Dec 4, 2026, ~3:45 PM MST. Read-only. Repo heads read: peasant e0d117a, redact 54fc95c, village d562729 (/tmp/pl6-clones).

## Verdict: NO (partial at best)
Git gives you the source at the pins (peasant be2bc57f, redact d9af602 / 3e704b5) and the push `--profile-output` flag. Everything else that made these runs work is off-repo on this box:
- the dataset generator and the 3.7 GB synthetic datasets,
- the harness scripts (setup/push/rtime/run-*.sh),
- three uncommitted source patches: `zz_localprof.go` (peasant, supplies PEASANT_CPUPROFILE / PEASANT_HEAPPROFILE pprof — the profiler-samples ratio depends on it), `zz_fix.go` + `redactor.go` edits (redact-68-fix, REDACT_MEMO / REDACT_NORESIDUE), and a REDACT_DUMP patch (redact-016-dump),
- the `replace` directive into /tmp paths,
- the freeze-screen method (dmesg counts, samples/(user+sys) gate).
GitHub code search for REDACT_MEMO, REDACT_NORESIDUE, zzNoResidue and PEASANT_CPUPROFILE across peasant-labs: 0 hits. Local peasant@e0d117a also has no PEASANT_CPUPROFILE. So the env vars are local-only, as believed.
The 016 vs PR #68 baseline timing could be rebuilt by hand from Git, with a different dataset. The CPU-profile ratios, fix variants and 2 GB set 007 can't be rebuilt without copying the off-repo files.

## Dependency table
| Dependency | Where it lives | Needed? |
|---|---|---|
| peasant source | GitHub peasant@be2bc57f (copy at /tmp/pr68-vs-pre/src/peasant, no .git) | Required. In Git |
| redact 016 | GitHub redact@d9af602 (v0.1.6) | Required. In Git |
| redact PR #68 | GitHub redact@3e704b5 (PR head now 210d473) | Required. In Git if the commit is kept |
| `replace github.com/peasant-labs/redact => /tmp/pr68-vs-pre/src/redact-*` in peasant go.mod (go.mod.orig kept) | off-repo, local edit | Required. Easy to redo |
| zz_localprof.go (PEASANT_CPUPROFILE/HEAPPROFILE) | off-repo: /tmp/pr68-vs-pre/src/peasant/cmd/peasant/ | Required for the pprof and the freeze ratio |
| zz_fix.go + redactor.go diff (REDACT_MEMO=1/2, REDACT_NORESIDUE=1) | off-repo: /tmp/pr68-vs-pre/src/redact-68-fix/ | Required for fix variants only |
| REDACT_DUMP patch | off-repo: /tmp/pr68-vs-pre/src/redact-016-dump/ | Helpful (003 corpus dump only) |
| zz_bench_test.go, zz_bench_engine_test.go (go test -bench) | off-repo: /tmp/pr68-vs-pre/src/redact-68/ | Helpful (bench-003-*.txt) |
| Dataset generator generate_bench_datasets.py | off-repo: /workspace/peasant-labs/bench-datasets/scripts/ (UUIDs seeded deterministically) | Required |
| Datasets 001–007 (synthetic, Sep 21; 001 copied from peasant e2e testdata; has deliberate fake secrets) | off-repo: /workspace/peasant-labs/bench-datasets/sets/ (3.7 GB; 007 = 2.1 GB, 217 files, 2,167,699,498 B) | Required (or regenerate) |
| Harness: setup.sh (HOME/XDG isolation, config.yaml, fake credentials to 127.0.0.1:9, harvest with GOMEMLIMIT=3GiB, pristine snapshot), push.sh, rtime (python rusage), run-all/run-large/run-fix-large/run-007.sh | off-repo: /tmp/pr68-vs-pre/harness/ | Required |
| Harvested DB snapshots data-home.pristine | off-repo: /tmp/pr68-vs-pre/runs/ (26 GB; 007 is 14 GB) | Output. Rebuilt by setup.sh |
| flock /workspace/peasant-labs/qa-heavy.lock | box convention; not in any harness script found | Helpful only (box sharing) |
| Freeze screen (samples ÷ user+sys ≥0.95; dmesg balloon/fork/watchdog counts) | reports + chat only; no script found | Required for a "clean" gate |
| Go toolchain | go.mod: redact-68 go 1.26.0, redact-016 1.25.5, peasant 1.26.0; box today go1.27.3. The run logs record the version used ("go=" line in wrapper.log) | Required: pin and record it |
| Machine | this box: 8 vCPU, 15 GiB, container/VM (detect-virt: container-other), virtio_balloon (902 balloon dmesg lines now) | Context. A quiet non-balloon host is the point of the rerun |
| Results, charts | /workspace/peasant-labs/reports/pr68-vs-pre-gore2-profiling/, report-backups/…/make_charts.py, /tmp/pr68-vs-pre/edit_*.py | Output only |

Repo-side bench assets (none drive this benchmark): peasant has Go benchmarks (sourcepreview capture_bench, store content_write_bench, indexformat title_refs_scaling); redact has observation_benchmark_test.go; schema has tools/capture-differential/bench_test.go. No dataset generator, no harness and no bench README in any repo.

## Off-repo files on the box
mtimes are box-local MST. None of these paths is inside a Git work tree.
| Path | Size | mtime | Contents | Needed? |
|---|---|---|---|---|
| /workspace/peasant-labs/bench-datasets/scripts/generate_bench_datasets.py, summary.json | small | Nov 29 03:54 | streaming synthetic JSONL generator for Claude, Codex and Cursor | required |
| /workspace/peasant-labs/bench-datasets/{README,GENERATION-LOG}.md | 8.5 KB / 2.3 KB | Nov 29 03:54 | generation record and per-set size table | helpful |
| /workspace/peasant-labs/bench-datasets/sets/001–007 | 3.7 GB (007 2.1 GB) | Nov 29 03:54 | synthetic datasets + MANIFEST.json (fake secrets; contents not read) | required (or regenerate) |
| /workspace/peasant-labs/bench-runs/ (001–007, 007-local-village) | 13 GB | Nov 29 03:54–55 | older run homes and profiles (config-home, data-home) | output-only |
| /tmp/pr68-vs-pre/harness/*.sh, rtime | ~20 KB | Nov 29 11:46 – Nov 30 11:05 | runner scripts and rusage wrapper | required |
| /tmp/pr68-vs-pre/src/ (peasant, redact-016, -016-dump, -68, -68-fix) | 52 MB | Nov 29 11:46–12:14 | patched source trees, no .git | required (patches) |
| /tmp/pr68-vs-pre/{peasant,redact-016,redact-68}.sha | 41 B each | Nov 29 11:45 | pin SHAs | helpful |
| /tmp/pr68-vs-pre/bin/ | 408 MB | Nov 29 11:47 | peasant-016, -016-dump, -pr68, -fix (+ variant symlinks) | output-only (rebuild) |
| /tmp/pr68-vs-pre/runs/ | 26 GB | Nov 29 – Dec 1 09:02 | isolated HOME/XDG trees + pristine harvested DBs | output-only |
| /tmp/pr68-vs-pre/profiles/ | 31 MB | Nov 29 – Dec 1 08:40 | cpu.N.pprof, allocs.N.pprof, push-profile JSON, push.err with RTIME | output-only |
| /tmp/pr68-vs-pre/dumps/ | 20 MB | Nov 29 12:12 | 003 redact-text corpus dump (may hold secret-shaped text), push profile | output-only |
| /tmp/pr68-vs-pre/{wrapper,nohup,large,large-007,fix-large}.log | 10–26 KB | Nov 29 12:12 – Dec 1 10:12 | run logs: go version, nproc, RTIME, free/df | helpful (provenance) |
| /tmp/pr68-vs-pre/edit_*.py, verify-*.png | ~35 KB / 480 KB | Dec 1 10:47–10:50 | report editing scripts and chart checks | output-only |
| /tmp/pr68-vs-pre/harness/bench-003-*.txt | ~13 KB | Nov 29 12:16–12:21 | go test -bench output | output-only |
| /tmp/pr68-report-backup | 72 KB | – | report backup | output-only |
| /workspace/peasant-labs/report-backups/pr68-vs-pre-20261201/ | small | Dec 1 | RESULTS.md, timings.tsv, make_charts.py, comparison.html | helpful (charts) |
| /workspace/peasant-labs/reports/pr68-vs-pre-gore2-profiling/ incl. freeze-screen.tsv | small | Dec 1 | results and freeze screen | output-only |
| /workspace/peasant-labs/reports/epic-drafts/stall-explanation-20261204.md | small | Dec 4 | stall analysis | helpful |
| /workspace/peasant-labs/qa-heavy.lock, redact-BACKLOG.md | small | – | box lock file and backlog | helpful (box only) |
| dmesg captures | none saved as files; counts only in freeze-screen.tsv | – | – | gap |
| VM/balloon config | none on box; host-side | – | – | n/a |
| ~/.bash_history | exists | – | no pr68-vs-pre or qa-heavy entries | n/a |
| /var/tmp | – | – | nothing relevant | n/a |
| /tmp/rdp | absent | – | – | n/a |

## Minimal set to commit or document (recommendation only)
1. Commit the harness (setup.sh, push.sh, rtime and one parameterised runner) with the generator into a bench dir in polyrepo or redact. Replace /tmp paths with variables.
2. Upstream zz_localprof.go as a supported profiling hook in peasant (env or flag). Without it there's no CPU profile and no freeze ratio.
3. Push the fix-variant patch as a branch (e.g. redact `bench/memo-noresidue` on top of 3e704b5) and document REDACT_MEMO and REDACT_NORESIDUE there, or drop the variants.
4. Document regeneration: generator command, target sizes, seeds, and the expected bytes and file counts per set. Don't commit the data.
5. Check in a script for the clean-run gate (pprof samples ÷ user+sys ≥ 0.95, dmesg balloon, fork and watchdog counts before and after), and record the Go version, nproc and RAM in each run.
6. Keep a durable tag or branch for 3e704b5, since the PR head has moved to 210d473.
