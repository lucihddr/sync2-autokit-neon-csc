#!/usr/bin/env python3
"""Build self-contained v2 install (akneonb-*) and stock rollback (akundob-*)
s2am car jobs using external ford-sync-2-carplay (s2am) and SyncExtPack.

Note: s2am/job.py enforces JOB_ID = r"\\d{8}-\\d{6}-[a-z]{2,8}-[0-9a-f]{4}"
(lowercase ASCII letters only, length 2-8, no digits — hence akneonb/akundob).
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ORIG_SIZE = 369664
ORIG_SHA256 = "2b1f16062e3be97bbe8deacc1eb493ab9207dbaba5c1dd3f043125884d6f9052"
V1_SIZE = 370688
V1_SHA256 = "3bb6c3ac1583b5b6699038ca499557d565c38775c65e46027b182f18f3b3716e"
V2_SIZE = 371712
V2_SHA256 = "68d74d592c8b4a456b4a4dd6dfc6d8584715627a76340fb9e6cd30a9023e1f6d"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_meta(job, runner_name: str, header: str) -> bytes:
    entries = {
        "HEADER": header,
        "VERSION": f"s2am {job.id} for: {job.serial}",
        "POST_APP": f"{job.job_dir}/{runner_name}.exe",
    }
    return "".join(f"{k}={v}\n" for k, v in entries.items()).encode("utf-16-le")


def build_one(job, header_title: str, swap_lines: list[str], extra: dict[str, bytes],
              out_dir: Path, upstream: Path, mortscript, pack, runner_name: str,
              ms_src: Path, mr_src: Path, header_fn, inv_fn, footer_fn) -> Path:
    script = "\r\n".join(
        mortscript.harden(ln) for ln in (header_fn(job) + swap_lines + inv_fn() + footer_fn(job))
    ) + "\r\n"
    mortscript.check(script)

    workdir = out_dir / job.id
    if workdir.exists():
        shutil.rmtree(workdir)
    target = workdir / "payload" / job.job_dir.lstrip("/")
    target.mkdir(parents=True)

    shutil.copy2(upstream / ms_src, target / "MortScript.exe")
    shutil.copy2(upstream / mr_src, target / f"{runner_name}.exe")
    (target / f"{runner_name}.mscr").write_bytes(script.encode("ascii"))
    for name, data in extra.items():
        (target / name).write_bytes(data)

    job.files = {
        "/" + p.relative_to(workdir / "payload").as_posix(): sha256_bytes(p.read_bytes())
        for p in sorted(target.iterdir()) if p.is_file()
    }
    (target / "job.json").write_bytes(job.to_json().encode())
    (workdir / "meta.txt").write_bytes(make_meta(job, runner_name, header_title))
    (workdir / "job.json").write_bytes(job.to_json().encode())

    return pack.build(job, workdir, upstream)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--serial", required=True, help="8-character APIM serial (no letter O)")
    ap.add_argument("--s2am-repo", required=True, type=Path, help="Path to ford-sync-2-carplay checkout")
    ap.add_argument("--upstream", required=True, type=Path, help="Path to SyncExtPack checkout")
    ap.add_argument("--orig", required=True, type=Path, help="Path to your stock AutoKit.exe")
    ap.add_argument("--v2", required=True, type=Path, help="Path to patched v2 AutoKit.exe")
    ap.add_argument("--helper", required=True, type=Path, help="Path to built s2amakswap2.exe")
    ap.add_argument(
        "--backup-path",
        default=None,
        help=r"Car backup file path (default: \SyncExtendedPack\_s2am\backup\<install_id>\AutoKit.exe)",
    )
    ap.add_argument("--out-dir", default=Path("jobs"), type=Path, help="Output directory for job folders")
    args = ap.parse_args()

    sys.path.insert(0, str(args.s2am_repo.resolve()))
    from s2am import mortscript, native, pack  # noqa: E402
    from s2am.job import (  # noqa: E402
        AUTOKIT_CE,
        BACKUP_DIR,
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

    orig_bytes = args.orig.read_bytes()
    v2_bytes = args.v2.read_bytes()
    helper_bytes = args.helper.read_bytes()

    if len(orig_bytes) != ORIG_SIZE or sha256_bytes(orig_bytes) != ORIG_SHA256:
        raise SystemExit("stock AutoKit.exe size/SHA-256 mismatch")
    if len(v2_bytes) != V2_SIZE or sha256_bytes(v2_bytes) != V2_SHA256:
        raise SystemExit("v2 AutoKit.exe size/SHA-256 mismatch")
    native.check(helper_bytes, "s2amakswap2.exe")
    print(f"Verified s2amakswap2.exe: {len(helper_bytes)} B, sha256={sha256_bytes(helper_bytes)}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    install_id = f"{stamp}-akneonb-{secrets.token_hex(2)}"
    undo_id = f"{stamp}-akundob-{secrets.token_hex(2)}"

    backup_file_ce = args.backup_path or f"{BACKUP_DIR}\\{install_id}\\AutoKit.exe"
    backup_dir_ce = backup_file_ce.rsplit("\\", 1)[0]

    ak_exe = _quote(f"{AUTOKIT_CE}\\AutoKit.exe")
    bk_dir = _quote(backup_dir_ce)
    bk_exe = _quote(backup_file_ce)

    j_inst = validate(Job(args.serial, "akneonb", id=install_id, params={
        "action": "install-v2",
        "kernel": "neon_v2_hints_pld",
        "orig_size": ORIG_SIZE, "orig_sha256": ORIG_SHA256,
        "v1_size": V1_SIZE, "v1_sha256": V1_SHA256,
        "v2_size": V2_SIZE, "v2_sha256": V2_SHA256,
        "orig_backup": backup_file_ce,
    }))
    jd_i = _quote(ce_path(j_inst.job_dir))
    swap_inst = [
        'If (ProcExists("AutoKit.exe"))',
        '  WriteFile(out & "\\busy.txt", "AutoKit is running; restart SYNC and insert stick again")',
        "  Exit",
        "EndIf",
        f"jd = {jd_i}",
        f"ak = {ak_exe}",
        f"bk = {bk_exe}",
        'MkDir("\\SyncExtendedPack\\_s2am")',
        f"MkDir({_quote(BACKUP_DIR)})",
        f"MkDir({bk_dir})",
        'cfg = "install^NL^" & jd & "\\v2-AutoKit.exe^NL^" & ak & "^NL^" & bk & "^NL^" & out & "^NL^"',
        'WriteFile(jd & "\\akswap2.cfg", cfg)',
        'RunWait(jd & "\\s2amakswap2.exe", jd & "\\akswap2.cfg")',
        'If (NOT FileExists(out & "\\akneon2-applied.txt"))',
        "  Exit",
        "EndIf",
    ]
    bin_inst = build_one(
        j_inst, "s2am akneonb install (v2-hints-pld)", swap_inst,
        {"s2amakswap2.exe": helper_bytes, "v2-AutoKit.exe": v2_bytes},
        args.out_dir, args.upstream, mortscript, pack, RUNNER_NAME,
        MORTSCRIPT_SOURCE, MORTRUNNER_SOURCE, _header, _inventory, _footer,
    )
    print(f"INSTALL v2 job: {install_id}")
    print(f"  dir:         {args.out_dir / install_id}")
    print(f"  install.bin: {bin_inst.stat().st_size} B, sha256={sha256_bytes(bin_inst.read_bytes())}")

    j_undo = validate(Job(args.serial, "akneonb", id=undo_id, params={
        "action": "restore-orig",
        "restore": install_id,
        "orig_size": ORIG_SIZE, "orig_sha256": ORIG_SHA256,
        "v1_sha256": V1_SHA256, "v2_sha256": V2_SHA256,
        "orig_backup": backup_file_ce,
    }))
    jd_u = _quote(ce_path(j_undo.job_dir))
    swap_undo = [
        'If (ProcExists("AutoKit.exe"))',
        '  WriteFile(out & "\\busy.txt", "AutoKit is running; restart SYNC and insert undo stick again")',
        "  Exit",
        "EndIf",
        f"jd = {jd_u}",
        f"ak = {ak_exe}",
        f"bk = {bk_exe}",
        'cfg = "restore^NL^" & jd & "\\orig-AutoKit.exe^NL^" & ak & "^NL^" & bk & "^NL^" & out & "^NL^"',
        'WriteFile(jd & "\\akswap2.cfg", cfg)',
        'RunWait(jd & "\\s2amakswap2.exe", jd & "\\akswap2.cfg")',
        'If (NOT FileExists(out & "\\akneon2-restored.txt"))',
        "  Exit",
        "EndIf",
    ]
    bin_undo = build_one(
        j_undo, "s2am akundob restore stock", swap_undo,
        {"s2amakswap2.exe": helper_bytes, "orig-AutoKit.exe": orig_bytes},
        args.out_dir, args.upstream, mortscript, pack, RUNNER_NAME,
        MORTSCRIPT_SOURCE, MORTRUNNER_SOURCE, _header, _inventory, _footer,
    )
    print(f"UNDO v2 job:    {undo_id}")
    print(f"  dir:         {args.out_dir / undo_id}")
    print(f"  install.bin: {bin_undo.stat().st_size} B, sha256={sha256_bytes(bin_undo.read_bytes())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
