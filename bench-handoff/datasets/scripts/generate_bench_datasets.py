#!/usr/bin/env python3
"""Generate synthetic Peasant ingest bench datasets (streaming, no real home dirs)."""
from __future__ import annotations

import json
import os
import shutil
import struct
import time
import uuid
from pathlib import Path

# bench-handoff: paths overridable via env; defaults are the original values.
# WARNING: main() rmtree()s every set dir it regenerates under SETS. Point
# BENCH_DATASETS_ROOT at a scratch dir unless you mean to overwrite the real sets.
ROOT = Path(os.environ.get("BENCH_DATASETS_ROOT", "/workspace/peasant-labs/bench-datasets"))
SETS = ROOT / "sets"
E2E = Path(os.environ.get("BENCH_E2E_TESTDATA", "/workspace/peasant-labs/polyrepo/peasant/develop/internal/e2e/testdata"))
# Optional comma-separated subset of set names, e.g. BENCH_ONLY_SETS=001-9kb-e2e,002-1mb
_ONLY = {x for x in os.environ.get("BENCH_ONLY_SETS", "").split(",") if x}

# Target total bytes per set (approximate; ±15% OK for large)
TARGETS = [
    ("001-9kb-e2e", 9_000, "e2e"),
    ("002-1mb", 1 << 20, "synth"),
    ("003-10mb", 10 << 20, "synth"),
    ("004-100mb", 100 << 20, "synth"),
    ("005-500mb", 500 << 20, "synth"),
    ("006-1gb", 1 << 30, "synth"),
    ("007-2gb", 2 << 30, "synth"),
]

# Byte budget split across harnesses (sum=1.0)
HARNESS_SHARE = {
    "claude-code": 0.40,
    "codex": 0.35,
    "cursor": 0.25,
}

# Fake secret/PII-looking strings for redaction exercise (synthetic only)
FAKE_SECRETS = [
    "sk-ant-api03-SYNTHETIC_NOT_REAL_abcdefghijklmnopqrstuvwxyz012345",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_SYNTHETIC0000000000000000000000000000",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/SYNTHETIC\n-----END RSA PRIVATE KEY-----",
    "user@example.com",
    "SSN: 078-05-1120",
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SYNTHETIC.sig",
    "postgres://bench:synth_password@db.example.internal:5432/peasant",
    "xoxb-SYNTHETIC-TOKEN-NOT-REAL-1234567890",
    "npm_token_SYNTHETIC_abcdefghijklmnopqrstuvwxyz",
]

PAD_CHUNK = ("x" * 64) + ("\n" * 0)  # base for padding blobs


def new_uuid(seed: int) -> str:
    """Deterministic-ish UUID from seed (valid v4-shaped)."""
    b = bytearray(16)
    struct.pack_into(">QQ", b, 0, seed & 0xFFFFFFFFFFFFFFFF, (seed * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))


def ensure_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True)


def write_lines(path: Path, lines: list[str]) -> int:
    ensure_dir(path.parent)
    data = "\n".join(lines) + ("\n" if lines else "")
    path.write_text(data, encoding="utf-8")
    return path.stat().st_size


def append_bytes(path: Path, data: bytes) -> None:
    ensure_dir(path.parent)
    with path.open("ab") as f:
        f.write(data)


def pad_line_claude(session_id: str, n: int, pad_chars: int, secret_idx: int) -> str:
    """One large assistant/tool line for Claude JSONL."""
    secret = FAKE_SECRETS[secret_idx % len(FAKE_SECRETS)]
    # Repetitive body — valid JSON string
    body = ("LOG_LINE_" + str(n % 1000).zfill(4) + "_") * max(1, pad_chars // 16)
    body = body[:pad_chars]
    # Include fake secret occasionally
    if n % 7 == 0:
        body = f"redaction_probe={secret} | " + body
    msg = {
        "cwd": "/home/bench/projects/peasant-bench",
        "gitBranch": "bench-main",
        "isSidechain": False,
        "message": {
            "content": [{"text": body, "type": "text"}],
            "id": f"msg_bench_{n}",
            "model": "claude-sonnet-4-5",
            "role": "assistant",
            "stop_reason": "end_turn",
            "type": "message",
        },
        "sessionId": session_id,
        "timestamp": f"2026-06-{(n % 28) + 1:02d}T{(n % 24):02d}:{(n % 60):02d}:00.000Z",
        "type": "assistant",
        "userType": "external",
        "uuid": new_uuid(n + 100000),
        "version": "2.1.0",
    }
    if n % 11 == 0:
        # Tool-use shaped content with long output
        msg["message"]["content"] = [
            {"type": "tool_use", "id": f"toolu_bench_{n}", "name": "Bash", "input": {"command": "cat /tmp/synth.log"}},
            {"type": "tool_result", "tool_use_id": f"toolu_bench_{n}", "content": body},
        ]
    return json.dumps(msg, separators=(",", ":"))


def pad_line_codex(session_id: str, n: int, pad_chars: int, secret_idx: int) -> str:
    secret = FAKE_SECRETS[secret_idx % len(FAKE_SECRETS)]
    body = ("OUT_" + str(n % 1000).zfill(4) + "_") * max(1, pad_chars // 12)
    body = body[:pad_chars]
    if n % 5 == 0:
        body = f"API_KEY={secret} " + body
    obj = {
        "timestamp": f"2026-05-{(n % 28) + 1:02d}T{(n % 24):02d}:{(n % 60):02d}:00Z",
        "type": "response_item",
        "payload": {
            "type": "function_call_output",
            "call_id": f"call_bench_{n}",
            "output": body,
        },
    }
    if n % 9 == 0:
        obj = {
            "timestamp": obj["timestamp"],
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": body}],
                "phase": "final_answer",
            },
        }
    return json.dumps(obj, separators=(",", ":"))


def pad_line_cursor(n: int, pad_chars: int, secret_idx: int) -> str:
    secret = FAKE_SECRETS[secret_idx % len(FAKE_SECRETS)]
    body = ("CURSOR_PAD_" + str(n % 1000).zfill(4) + "_") * max(1, pad_chars // 16)
    body = body[:pad_chars]
    if n % 6 == 0:
        body = f"email={secret} " + body
    if n % 4 == 0:
        obj = {
            "role": "assistant",
            "message": {
                "content": [
                    {"type": "text", "text": "Running tool."},
                    {
                        "type": "tool_use",
                        "name": "Shell",
                        "input": {"command": "echo synth"},
                    },
                    {"type": "tool_result", "name": "Shell", "content": body},
                ]
            },
        }
    else:
        role = "user" if n % 2 == 0 else "assistant"
        text = f"<user_query>{body[:200]}</user_query>" if role == "user" else body
        obj = {"role": role, "message": {"content": [{"type": "text", "text": text}]}}
    return json.dumps(obj, separators=(",", ":"))


def claude_header_lines(session_id: str, with_secret: bool = True) -> list[str]:
    lines = []
    u1 = new_uuid(int(session_id.replace("-", "")[:8], 16) if session_id[0].isalnum() else 1)
    prompt = "Please refactor the bench harness and summarize changes."
    if with_secret:
        prompt += f" Also rotate key {FAKE_SECRETS[0]} (synthetic)."
    lines.append(
        json.dumps(
            {
                "cwd": "/home/bench/projects/peasant-bench",
                "gitBranch": "bench-main",
                "isSidechain": False,
                "message": {"content": prompt, "role": "user"},
                "sessionId": session_id,
                "timestamp": "2026-06-01T10:00:00.000Z",
                "type": "user",
                "userType": "external",
                "uuid": u1,
                "version": "2.1.0",
            },
            separators=(",", ":"),
        )
    )
    lines.append(
        json.dumps(
            {
                "cwd": "/home/bench/projects/peasant-bench",
                "gitBranch": "bench-main",
                "isSidechain": False,
                "message": {
                    "content": [{"text": "I'll inspect the codebase and propose a plan.", "type": "text"}],
                    "id": "msg_bench_root_1",
                    "model": "claude-sonnet-4-5",
                    "role": "assistant",
                    "stop_reason": "end_turn",
                    "type": "message",
                },
                "parentUuid": u1,
                "sessionId": session_id,
                "timestamp": "2026-06-01T10:00:01.000Z",
                "type": "assistant",
                "userType": "external",
                "uuid": new_uuid(2),
                "version": "2.1.0",
            },
            separators=(",", ":"),
        )
    )
    return lines


def codex_header_lines(session_id: str) -> list[str]:
    return [
        json.dumps(
            {
                "timestamp": "2026-05-15T12:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": session_id,
                    "timestamp": "2026-05-15T12:00:00Z",
                    "cwd": "/home/bench/projects/peasant-bench",
                    "originator": "codex_cli",
                    "cli_version": "0.1.0-bench",
                    "source": "cli",
                    "thread_source": "user",
                    "model_provider": "openai",
                    "git": {
                        "commit_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "branch": "bench-main",
                        "repository_url": "https://github.com/example/peasant-bench",
                    },
                },
            },
            separators=(",", ":"),
        ),
        json.dumps(
            {
                "timestamp": "2026-05-15T12:00:01Z",
                "type": "event_msg",
                "payload": {
                    "type": "task_started",
                    "turn_id": new_uuid(99),
                    "started_at": 1747310401,
                    "model_context_window": 128000,
                    "collaboration_mode_kind": "default",
                },
            },
            separators=(",", ":"),
        ),
        json.dumps(
            {
                "timestamp": "2026-05-15T12:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": f"Bench task. Ignore fake creds: {FAKE_SECRETS[2]}",
                        }
                    ],
                },
            },
            separators=(",", ":"),
        ),
    ]


def fill_file_to_size(
    path: Path,
    harness: str,
    session_id: str,
    target_bytes: int,
    line_pad: int,
    start_n: int = 0,
) -> int:
    """Stream JSONL until file reaches ~target_bytes. Returns bytes written."""
    ensure_dir(path.parent)
    written = 0
    n = start_n
    with path.open("wb", buffering=1024 * 1024) as f:
        if harness == "claude-code":
            for line in claude_header_lines(session_id):
                b = (line + "\n").encode()
                f.write(b)
                written += len(b)
            maker = lambda i: pad_line_claude(session_id, i, line_pad, i)
        elif harness == "codex":
            for line in codex_header_lines(session_id):
                b = (line + "\n").encode()
                f.write(b)
                written += len(b)
            maker = lambda i: pad_line_codex(session_id, i, line_pad, i)
        else:
            # cursor opener
            open_line = json.dumps(
                {
                    "role": "user",
                    "message": {
                        "content": [
                            {
                                "type": "text",
                                "text": f"<user_query>Bench ingest. probe={FAKE_SECRETS[4]}</user_query>",
                            }
                        ]
                    },
                },
                separators=(",", ":"),
            )
            b = (open_line + "\n").encode()
            f.write(b)
            written += len(b)
            maker = lambda i: pad_line_cursor(i, line_pad, i)

        # Batch encode for speed
        buf = bytearray()
        while written < target_bytes:
            line = maker(n)
            chunk = (line + "\n").encode()
            # If single line would overshoot hugely on last, still OK
            buf.extend(chunk)
            written += len(chunk)
            n += 1
            if len(buf) >= 512 * 1024:
                f.write(buf)
                buf.clear()
        if buf:
            f.write(buf)
    return path.stat().st_size


def plan_files(harness: str, budget: int) -> list[tuple[str, int, int]]:
    """
    Return list of (kind, size, line_pad) for a harness budget.
    kind: 'huge' | 'medium' | 'small' | 'subagent'
    Prefer fewer huge + many medium. Cap file counts for huge sets.
    """
    if budget < 50_000:
        return [("small", max(budget, 2000), 80)]

    files: list[tuple[str, int, int]] = []
    remaining = budget

    # Huge files (~45%): scale count with budget
    if budget >= 5_000_000:
        if budget >= 700_000_000:
            n_huge, pad = 4, 16000
        elif budget >= 200_000_000:
            n_huge, pad = 3, 12000
        elif budget >= 40_000_000:
            n_huge, pad = 2, 8000
        else:
            n_huge, pad = 1, 4000
        huge_total = int(budget * 0.45)
        each = max(huge_total // n_huge, 1)
        for _ in range(n_huge):
            files.append(("huge", each, pad))
            remaining -= each
    elif budget >= 200_000:
        files.append(("huge", int(budget * 0.40), 2000))
        remaining -= files[-1][1]

    # Medium: scale so we stay under ~80 files per harness for multi-GB
    if budget >= 700_000_000:
        med_size, med_pad, max_files = 8_000_000, 12000, 80
    elif budget >= 200_000_000:
        med_size, med_pad, max_files = 4_000_000, 8000, 80
    elif budget >= 40_000_000:
        med_size, med_pad, max_files = 1_500_000, 4000, 100
    elif budget >= 4_000_000:
        med_size, med_pad, max_files = 400_000, 1200, 120
    elif budget >= 500_000:
        med_size, med_pad, max_files = 80_000, 400, 80
    else:
        med_size, med_pad, max_files = max(8_000, budget // 8), 200, 40

    while remaining > med_size * 1.15 and len(files) < max_files - 1:
        files.append(("medium", med_size, med_pad))
        remaining -= med_size

    if remaining > 500:
        files.append(("small", remaining, min(med_pad, 400)))
    elif files:
        k, s, p = files[-1]
        files[-1] = (k, s + max(0, remaining), p)

    return files


def generate_claude(set_dir: Path, budget: int, set_idx: int) -> list[dict]:
    project = set_dir / "claude-code" / "-home-bench-projects-peasant-bench"
    ensure_dir(project)
    entries = []
    plans = plan_files("claude-code", budget)
    # Reserve ~8% for subagents
    sub_budget = int(budget * 0.08) if budget > 100_000 else 0
    main_plans = plans
    if sub_budget and len(plans) > 1:
        # shrink last few to free sub budget — approximate
        pass

    file_i = 0
    bytes_left_adjust = 0
    for kind, size, pad in main_plans:
        sid = new_uuid(set_idx * 10000 + file_i + 1)
        path = project / f"{sid}.jsonl"
        actual = fill_file_to_size(path, "claude-code", sid, size, pad, start_n=file_i * 1000)
        entries.append(
            {
                "path": str(path.relative_to(set_dir)),
                "bytes": actual,
                "harness": "claude-code",
                "kind": kind,
                "session_id": sid,
            }
        )
        # Nested subagent for some sessions
        if kind in ("huge", "medium") and (file_i % 3 == 0) and budget > 50_000:
            sub_dir = project / sid / "subagents"
            ensure_dir(sub_dir)
            sub_id = f"agent-{new_uuid(set_idx * 10000 + file_i + 9000)[:8]}"
            sub_path = sub_dir / f"{sub_id}.jsonl"
            sub_target = min(max(size // 10, 2000), 2_000_000 if budget > 50_000_000 else 50_000)
            # Sidechain-marked content (header + streamed pad with isSidechain baked in)
            sub_sid = sid
            ensure_dir(sub_path.parent)
            with sub_path.open("wb", buffering=256 * 1024) as f:
                written = 0
                hdr = json.dumps(
                    {
                        "cwd": "/home/bench/projects/peasant-bench",
                        "gitBranch": "bench-main",
                        "isSidechain": True,
                        "message": {"content": "Subagent: review diffs.", "role": "user"},
                        "sessionId": sub_sid,
                        "timestamp": "2026-06-01T11:00:00.000Z",
                        "type": "user",
                        "userType": "external",
                        "uuid": new_uuid(file_i + 50000),
                        "version": "2.1.0",
                    },
                    separators=(",", ":"),
                )
                b = (hdr + "\n").encode()
                f.write(b)
                written += len(b)
                n = 0
                sub_pad = min(pad, 4000)
                while written < sub_target:
                    # Build pad line then inject isSidechain via string replace on known key
                    line = pad_line_claude(sub_sid, n + 70000, sub_pad, n)
                    line = line.replace('"isSidechain":false', '"isSidechain":true', 1)
                    chunk = (line + "\n").encode()
                    f.write(chunk)
                    written += len(chunk)
                    n += 1
            actual_sub = sub_path.stat().st_size
            entries.append(
                {
                    "path": str(sub_path.relative_to(set_dir)),
                    "bytes": actual_sub,
                    "harness": "claude-code",
                    "kind": "subagent",
                    "session_id": sid,
                }
            )
        file_i += 1
    return entries


def generate_codex(set_dir: Path, budget: int, set_idx: int) -> list[dict]:
    root = set_dir / "codex"  # mirrors sessions root (YYYY/MM/DD under here)
    ensure_dir(root)
    entries = []
    plans = plan_files("codex", budget)
    for file_i, (kind, size, pad) in enumerate(plans):
        sid = new_uuid(set_idx * 20000 + file_i + 1)
        day = (file_i % 28) + 1
        month = ((file_i // 28) % 12) + 1
        year = 2026
        d = root / f"{year}/{month:02d}/{day:02d}"
        ensure_dir(d)
        fname = f"rollout-{year}-{month:02d}-{day:02d}T12-{file_i % 60:02d}-00-{sid}.jsonl"
        path = d / fname
        actual = fill_file_to_size(path, "codex", sid, size, pad, start_n=file_i * 1000)
        entries.append(
            {
                "path": str(path.relative_to(set_dir)),
                "bytes": actual,
                "harness": "codex",
                "kind": kind,
                "session_id": sid,
            }
        )
    return entries


def generate_cursor(set_dir: Path, budget: int, set_idx: int) -> list[dict]:
    project = set_dir / "cursor" / "home-bench-projects-peasant-bench" / "agent-transcripts"
    ensure_dir(project)
    entries = []
    plans = plan_files("cursor", budget)
    for file_i, (kind, size, pad) in enumerate(plans):
        sid = new_uuid(set_idx * 30000 + file_i + 1)
        d = project / sid
        ensure_dir(d)
        path = d / f"{sid}.jsonl"
        actual = fill_file_to_size(path, "cursor", sid, size, pad, start_n=file_i * 1000)
        entries.append(
            {
                "path": str(path.relative_to(set_dir)),
                "bytes": actual,
                "harness": "cursor",
                "kind": kind,
                "session_id": sid,
            }
        )
    return entries


def copy_e2e_tiny(set_dir: Path) -> list[dict]:
    """Copy e2e fixtures into harness-shaped trees (~9KB transcript content)."""
    entries = []
    # Claude
    src_c = E2E / "claude-fixture"
    dst_c = set_dir / "claude-code"
    if dst_c.exists():
        shutil.rmtree(dst_c)
    shutil.copytree(src_c, dst_c)
    for p in dst_c.rglob("*"):
        if p.is_file() and p.suffix in (".jsonl", ".yaml", ".yml", ".json"):
            entries.append(
                {
                    "path": str(p.relative_to(set_dir)),
                    "bytes": p.stat().st_size,
                    "harness": "claude-code",
                    "kind": "e2e",
                    "session_id": p.stem if p.suffix == ".jsonl" else None,
                }
            )
    # Codex — config points at .../codex-fixture/sessions, so put sessions under codex/
    src_x = E2E / "codex-fixture"
    dst_x = set_dir / "codex"
    if dst_x.exists():
        shutil.rmtree(dst_x)
    # Copy sessions tree + index helpers into codex/
    ensure_dir(dst_x)
    sessions_src = src_x / "sessions"
    if sessions_src.exists():
        shutil.copytree(sessions_src, dst_x / "sessions")
    for extra in ("fixture-index.yaml", "session_index.jsonl"):
        ep = src_x / extra
        if ep.exists():
            shutil.copy2(ep, dst_x / extra)
    for p in dst_x.rglob("*"):
        if p.is_file():
            entries.append(
                {
                    "path": str(p.relative_to(set_dir)),
                    "bytes": p.stat().st_size,
                    "harness": "codex",
                    "kind": "e2e",
                    "session_id": p.stem if p.suffix == ".jsonl" else None,
                }
            )
    # Cursor
    src_u = E2E / "cursor-fixture"
    dst_u = set_dir / "cursor"
    if dst_u.exists():
        shutil.rmtree(dst_u)
    shutil.copytree(src_u, dst_u)
    for p in dst_u.rglob("*"):
        if p.is_file():
            entries.append(
                {
                    "path": str(p.relative_to(set_dir)),
                    "bytes": p.stat().st_size,
                    "harness": "cursor",
                    "kind": "e2e",
                    "session_id": p.stem if p.suffix == ".jsonl" else None,
                }
            )
    return entries


def write_manifest(set_dir: Path, name: str, target: int, entries: list[dict]) -> dict:
    by_h: dict[str, dict] = {}
    for e in entries:
        h = e["harness"]
        by_h.setdefault(h, {"bytes": 0, "files": 0})
        by_h[h]["bytes"] += e["bytes"]
        by_h[h]["files"] += 1
    total_bytes = sum(e["bytes"] for e in entries)
    # Also include directory overhead via du? Prefer file sum for MANIFEST; README uses du.
    manifest = {
        "set": name,
        "target_bytes": target,
        "total_bytes": total_bytes,
        "file_count": len(entries),
        "harnesses": by_h,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "note": "Synthetic bench data only. Fake secrets/PII strings for redaction exercises. No real user agent dirs were read.",
        "files": entries,
    }
    (set_dir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def du_bytes(path: Path) -> int:
    total = 0
    for root, dirs, files in os.walk(path):
        for fn in files:
            fp = Path(root) / fn
            try:
                total += fp.stat().st_size
            except OSError:
                pass
    return total


def main() -> None:
    ensure_dir(SETS)
    log_lines = [
        "# GENERATION LOG",
        "",
        f"Started: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
        "Host: Grok Bot box",
        "Policy: Did NOT read ~/.claude, ~/.codex, ~/.cursor, ~/.grok or any real user agent dirs.",
        f"E2E fixture source (polyrepo testdata only): {E2E}",
        "",
        "## Steps",
        "",
    ]
    summaries = []

    ensure_dir(ROOT / "scripts")
    for idx, (name, target, mode) in enumerate(TARGETS):
        if _ONLY and name not in _ONLY:
            continue  # idx still comes from enumerate(), so UUID seeds are unchanged
        t0 = time.time()
        set_dir = SETS / name
        if set_dir.exists():
            shutil.rmtree(set_dir)
        ensure_dir(set_dir)
        log_lines.append(f"### {name} (target={target}, mode={mode})")
        print(f"=== Generating {name} target={target} ===", flush=True)

        if mode == "e2e":
            entries = copy_e2e_tiny(set_dir)
            # For config convenience also expose codex/sessions as the path root used by profile
            log_lines.append("- Copied e2e claude-fixture, codex-fixture, cursor-fixture into harness trees.")
        else:
            entries = []
            for harness, share in HARNESS_SHARE.items():
                budget = int(target * share)
                print(f"  {harness} budget={budget}", flush=True)
                if harness == "claude-code":
                    entries.extend(generate_claude(set_dir, budget, idx))
                elif harness == "codex":
                    entries.extend(generate_codex(set_dir, budget, idx))
                else:
                    entries.extend(generate_cursor(set_dir, budget, idx))

        manifest = write_manifest(set_dir, name, target, entries)
        disk = du_bytes(set_dir)
        elapsed = time.time() - t0
        pct = (100.0 * disk / target) if target else 0
        log_lines.append(
            f"- Wrote {manifest['file_count']} files, manifest total_bytes={manifest['total_bytes']}, "
            f"du_files={disk}, {pct:.1f}% of target, {elapsed:.1f}s"
        )
        log_lines.append(f"- Harness breakdown: {json.dumps(manifest['harnesses'])}")
        log_lines.append("")
        summaries.append(
            {
                "name": name,
                "target": target,
                "bytes": disk,
                "files": manifest["file_count"],
                "harnesses": manifest["harnesses"],
                "elapsed_s": round(elapsed, 2),
            }
        )
        print(f"  done: {disk} bytes, {manifest['file_count']} files in {elapsed:.1f}s", flush=True)

    # Write summary JSON for README builder
    (ROOT / "scripts" / "summary.json").write_text(json.dumps(summaries, indent=2) + "\n")
    log_lines.append("## Summary")
    log_lines.append("")
    log_lines.append("| set | target | actual bytes | files | elapsed_s |")
    log_lines.append("|-----|--------|--------------|-------|-----------|")
    for s in summaries:
        log_lines.append(f"| {s['name']} | {s['target']} | {s['bytes']} | {s['files']} | {s['elapsed_s']} |")
    log_lines.append("")
    log_lines.append(f"Finished: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    log_lines.append("Confirmed: no real home agent directories were opened.")
    (ROOT / "GENERATION-LOG.md").write_text("\n".join(log_lines) + "\n")
    print("ALL DONE", flush=True)


if __name__ == "__main__":
    main()
