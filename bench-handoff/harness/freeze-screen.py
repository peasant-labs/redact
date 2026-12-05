#!/usr/bin/env python3
"""Clean-run gate: screen finished push runs for VM stalls / freezes. NEW in bench-handoff.
Reads files the harness already wrote; runs nothing heavy.

usage: freeze-screen.py [PROFILES_DIR]        (default $BENCH_BASE/profiles = /tmp/pr68-vs-pre/profiles)
Per run (PROFILES_DIR/<set>/<variant>/push.N.err + cpu.N.pprof + push-profile.N.json) it prints the
same columns as reports/pr68-vs-pre-gore2-profiling/freeze-screen.tsv (minus the dmesg columns):
  wall_s user_plus_sys_s cpu_profile_samples_s samples_over_cpu samples_over_wall wall_over_cpu
  clock_duration_s clock_minus_monotonic_s flag
samples = "Total samples" from `go tool pprof -top cpu.N.pprof`.
STALL SCREEN: samples_over_cpu = samples / (user+sys).
  < 0.90  -> STALL (flagged; the run did not measure the code, a stall hid CPU from the sampler)
  < 0.78  -> FREEZE-SEVERE (heuristic calibrated on the Dec 1 table: 0.766 severe, 0.792 stall)
  0.90-0.95 -> MILD   (shown, not flagged in the Dec 1 table: 0.924/0.933 were 'ok')
  wall < 60 s -> n/a-short (sampler start/stop dominates; the Dec 1 screen covered sets 005-007 only)
  >= 0.95 -> ok  (CLEAN-RUN GATE = ok; every 005 016 run was 0.994-0.996)
clock_minus_monotonic_s = profile durationMs (wall clock) - RTIME wall (monotonic); big positive = VM suspend/clock jump.
"""
import glob, json, os, re, subprocess, sys

base = os.environ.get("BENCH_BASE", "/tmp/pr68-vs-pre")
root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(base, "profiles")
print("set\tvariant\trun\twall_s\tuser_plus_sys_s\tcpu_profile_samples_s\tsamples_over_cpu\tsamples_over_wall\twall_over_cpu\tclock_duration_s\tclock_minus_monotonic_s\tflag")
rows = 0
for err in sorted(glob.glob(os.path.join(root, "*", "*", "push.*.err"))):
    d = os.path.dirname(err)
    variant = os.path.basename(d); sset = os.path.basename(os.path.dirname(d))
    n = re.search(r"push\.(\d+)\.err$", err).group(1)
    t = open(err, errors="replace").read()
    m = re.search(r"RTIME \S+ wall=([0-9.]+) user=([0-9.]+) sys=([0-9.]+)", t)
    pp = os.path.join(d, f"cpu.{n}.pprof")
    if not m or not os.path.exists(pp):
        print(f"{sset}\t{variant}\t{n}\tNO-RTIME-OR-PPROF"); continue
    wall, cpu = float(m.group(1)), float(m.group(2)) + float(m.group(3))
    out = subprocess.run(["go", "tool", "pprof", "-top", "-nodecount=1", pp], capture_output=True, text=True).stdout
    s = re.search(r"Total samples = ([0-9.]+)(ms|s|m|h)", out)
    if not s:
        print(f"{sset}\t{variant}\t{n}\tPPROF-PARSE-FAIL"); continue
    samples = float(s.group(1)) * {"ms": 1e-3, "s": 1, "m": 60, "h": 3600}[s.group(2)]
    dur = ""; drift = ""
    pj = os.path.join(d, f"push-profile.{n}.json")
    if os.path.exists(pj):
        try:
            dur_s = json.load(open(pj))["run"]["durationMs"] / 1000.0
            dur = f"{dur_s:.1f}"; drift = f"{dur_s - wall:.1f}"
        except Exception:
            pass
    r = samples / cpu
    # sets 001-004 finish in <5 min and profile start/stop costs dominate the short ones; the Dec 1 screen covered 005-007 only
    flag = "n/a-short(<60s)" if wall < 60 else None
    flag = flag or "FREEZE-SEVERE" if r < 0.78 else "STALL" if r < 0.90 else "MILD" if r < 0.95 else "ok"
    print(f"{sset}\t{variant}\t{n}\t{wall:.3f}\t{cpu:.2f}\t{samples:.2f}\t{r:.3f}\t{samples/wall:.3f}\t{wall/cpu:.2f}\t{dur}\t{drift}\t{flag}")
    rows += 1
if rows == 0:
    print(f"no runs found under {root}", file=sys.stderr); sys.exit(1)
