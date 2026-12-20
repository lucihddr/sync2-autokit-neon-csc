#!/usr/bin/env python3
"""Build a read-only s2am microbenchmark job (cscbench) using external
ford-sync-2-carplay (s2am) and SyncExtPack.

Note: s2am/job.py enforces JOB_ID = r"\\d{8}-\\d{6}-[a-z]{2,8}-[0-9a-f]{4}"
(lowercase ASCII letters only, length 2-8, no digits).
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_meta(job, runner_name: str, header: str) -> bytes:
    entries = {
        "HEADER": header,
        "VERSION": f"s2am {job.id} for: {job.serial}",
        "POST_APP": f"{job.job_dir}/{runner_name}.exe",
    }
    return "".join(f"{k}={v}\n" for k, v in entries.items()).encode("utf-16-le")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--serial", required=True, help="8-character APIM serial (no letter O)")
    ap.add_argument("--s2am-repo", required=True, type=Path, help="Path to ford-sync-2-carplay checkout")
    ap.add_argument("--upstream", required=True, type=Path, help="Path to SyncExtPack checkout")
    ap.add_argument("--helper", required=True, type=Path, help="Path to built s2amcscbench.exe")
    ap.add_argument("--out-dir", default=Path("jobs"), type=Path, help="Output directory for job folder")
    args = ap.parse_args()

    sys.path.insert(0, str(args.s2am_repo.resolve()))
    from s2am import mortscript, native, pack  # noqa: E402
    from s2am.job import (  # noqa: E402
        MORTSCRIPT_SOURCE,
        MORTRUNNER_SOURCE,
        RUNNER_NAME,
        Job,
        _footer,
        _header,
        _inventory,
        _quote,
        ce_path,
        validate,
    )

    helper_bytes = args.helper.read_bytes()
    native.check(helper_bytes, "s2amcscbench.exe")
    print(f"Verified s2amcscbench.exe: {len(helper_bytes)} B, sha256={sha256_bytes(helper_bytes)}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    job_id = f"{stamp}-cscbench-{secrets.token_hex(2)}"
    job = validate(Job(args.serial, "cscbench", id=job_id, params={
        "mode": "read-only-microbenchmark",
        "width": 640,
        "height": 384,
        "frames": 200,
    }))

    jd = _quote(ce_path(job.job_dir))
    bench_lines = [
        'If (ProcExists("AutoKit.exe"))',
        '  WriteFile(out & "\\busy.txt", "AutoKit is running; restart SYNC and insert stick again")',
        "  Exit",
        "EndIf",
        f"jd = {jd}",
        'cfg = out & "\\cscbench.txt^NL^"',
        'WriteFile(jd & "\\cscbench.cfg", cfg)',
        'RunWait(jd & "\\s2amcscbench.exe", jd & "\\cscbench.cfg")',
        'If (NOT FileExists(out & "\\cscbench.txt"))',
        '  WriteFile(out & "\\cscbench-error.txt", "s2amcscbench.exe did not produce cscbench.txt")',
        "EndIf",
    ]
    script = "\r\n".join(
        mortscript.harden(ln) for ln in (_header(job) + bench_lines + _inventory() + _footer(job))
    ) + "\r\n"
    mortscript.check(script)

    workdir = args.out_dir / job.id
    if workdir.exists():
        shutil.rmtree(workdir)
    target = workdir / "payload" / job.job_dir.lstrip("/")
    target.mkdir(parents=True)

    shutil.copy2(args.upstream / MORTSCRIPT_SOURCE, target / "MortScript.exe")
    shutil.copy2(args.upstream / MORTRUNNER_SOURCE, target / f"{RUNNER_NAME}.exe")
    (target / f"{RUNNER_NAME}.mscr").write_bytes(script.encode("ascii"))
    (target / "s2amcscbench.exe").write_bytes(helper_bytes)

    job.files = {
        "/" + p.relative_to(workdir / "payload").as_posix(): sha256_bytes(p.read_bytes())
        for p in sorted(target.iterdir()) if p.is_file()
    }
    (target / "job.json").write_bytes(job.to_json().encode())
    (workdir / "meta.txt").write_bytes(make_meta(job, RUNNER_NAME, "s2am cscbench (read-only)"))
    (workdir / "job.json").write_bytes(job.to_json().encode())

    bin_path = pack.build(job, workdir, args.upstream)
    print(f"CSCBench job: {job_id}")
    print(f"  dir:         {workdir}")
    print(f"  install.bin: {bin_path.stat().st_size} B, sha256={sha256_bytes(bin_path.read_bytes())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
