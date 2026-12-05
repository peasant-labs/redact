#!/usr/bin/env python3
"""Check a sets/ directory against MANIFEST.tsv (path, bytes, sha256).

usage: verify_datasets.py SETS_DIR [--quick] [--sets 001-9kb-e2e,002-1mb,...]
  --quick   compare file lists and sizes only (no hashing)
Per-set MANIFEST.json files are skipped: they embed generated_at and were rewritten
by hand after the Sep 21 generation, so they are not reproducible byte for byte.
Exit 0 only if every selected set matches exactly (no missing, extra or differing files).
Prints counts only, never file contents.
"""
import csv, hashlib, os, sys

here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
quick = "--quick" in args
only = None
if "--sets" in args:
    only = set(args[args.index("--sets") + 1].split(","))
    args = [a for i, a in enumerate(args) if a != "--sets" and args[i - 1] != "--sets"]
args = [a for a in args if not a.startswith("--")]
root = args[0]
want = {}
with open(os.path.join(here, "MANIFEST.tsv")) as f:
    for r in list(csv.reader(f, delimiter="\t"))[1:]:
        s, p, b, h = r
        if p == "MANIFEST.json" or (only and s not in only):
            continue
        want.setdefault(s, {})[p] = (int(b), h)
bad = 0
for s in sorted(want):
    sd = os.path.join(root, s)
    have = {}
    for dp, _, fn in os.walk(sd):
        for f in fn:
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, sd)
            if rel != "MANIFEST.json":
                have[rel] = p
    missing = sorted(set(want[s]) - set(have))
    extra = sorted(set(have) - set(want[s]))
    wrong = []
    for rel, (b, h) in want[s].items():
        p = have.get(rel)
        if not p:
            continue
        if os.path.getsize(p) != b:
            wrong.append(rel); continue
        if not quick:
            d = hashlib.sha256()
            with open(p, "rb") as fh:
                for blk in iter(lambda: fh.read(1 << 22), b""):
                    d.update(blk)
            if d.hexdigest() != h:
                wrong.append(rel)
    ok = not (missing or extra or wrong)
    bad += 0 if ok else 1
    print(f"{'OK  ' if ok else 'FAIL'} {s}: {len(want[s])} files, missing={len(missing)} extra={len(extra)} mismatch={len(wrong)} ({'sizes' if quick else 'sha256'})")
    for rel in (missing + extra + wrong)[:5]:
        print("     e.g.", rel)
sys.exit(1 if bad else 0)
