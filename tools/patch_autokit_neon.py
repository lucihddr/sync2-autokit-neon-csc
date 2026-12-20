#!/usr/bin/env python3
"""Append an alignment-safe ARMv7 NEON I420->RGB565 section (.neon, RX) to
AutoKit.exe (2022.02.15-5897) and redirect its two bl 0x000278c0 call sites
(0x29ecc and 0x29f40).

Works cleanly on BOTH stock AutoKit.exe (stock audio) and audio-patched
AutoKit.exe (with .wohook already appended) without hard-coding .wohook assumptions.

Reuses PE helpers from ford-sync-2-carplay/tools/patch_waveout.py (pass via
--s2am-repo or S2AM_REPO env var; defaults to ../ford-sync-2-carplay).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

_REPO = Path(os.environ.get("S2AM_REPO", Path.home() / "sync2/ford-sync-2-carplay"))
sys.path.insert(0, str(_REPO / "tools"))
import patch_waveout as pw  # noqa: E402

NEON_SECTION_NAME = b".neon\x00\x00\x00"
NEON_SECTION_FLAGS = 0x60000020  # CNT_CODE | MEM_EXECUTE | MEM_READ (RX)
ORIG_CSC_VA = 0x000278C0
CALL_SITES_VA = (0x00029ECC, 0x00029F40)
EXPECTED_ORIG_PROLOGUE = 0xE92D4FF0  # push {r4-r9, sl, fp, lr}
EXPECTED_LUT_VA = 0x00054560


def encode_bl(src_va: int, dst_va: int) -> int:
    diff = dst_va - (src_va + 8)
    if diff % 4 != 0:
        raise ValueError(f"Unaligned branch target: 0x{src_va:08x} -> 0x{dst_va:08x}")
    imm24 = diff >> 2
    if not (-0x800000 <= imm24 <= 0x7FFFFF):
        raise ValueError(f"Branch out of ±32 MiB BL range: 0x{src_va:08x} -> 0x{dst_va:08x}")
    return 0xEB000000 | (imm24 & 0x00FFFFFF)


def va_to_raw(image: pw.PEImage, va: int) -> int:
    rva = va - image.image_base
    for sec in image.sections:
        if sec.virtual_address <= rva < sec.virtual_address + sec.raw_size:
            return sec.raw_pointer + (rva - sec.virtual_address)
    raise pw.PatchError(f"VA 0x{va:08x} not mapped in any section")


def patch_exe(exe_bytes: bytes, neon_blob: bytes) -> tuple[bytes, dict]:
    image = pw.PEImage(exe_bytes)
    if image.image_base != 0x00010000:
        raise pw.PatchError(f"Unexpected ImageBase 0x{image.image_base:08x} (expected 0x00010000)")
    if any(sec.name == NEON_SECTION_NAME for sec in image.sections):
        raise pw.PatchError("Binary already contains a .neon section")

    last = max(image.sections, key=lambda s: s.raw_pointer + s.raw_size)
    if len(image.data) != last.raw_pointer + last.raw_size:
        raise pw.PatchError("File has overlay data after its last section")
    if image.directory(4)[0]:
        raise pw.PatchError("Module carries a certificate table")

    header_end = image.section_table + 40 * (len(image.sections) + 1)
    first_raw = min(s.raw_pointer for s in image.sections if s.raw_size)
    if header_end > min(first_raw, image.size_of_headers) or any(
        image.data[header_end - 40 : header_end]
    ):
        raise pw.PatchError("No free room for another section header")

    # Sanity-check original converter prologue & both call sites.
    orig_raw = va_to_raw(image, ORIG_CSC_VA)
    prolog = image.u32(orig_raw)
    if prolog != EXPECTED_ORIG_PROLOGUE:
        raise pw.PatchError(
            f"Unexpected prologue at 0x{ORIG_CSC_VA:08x}: 0x{prolog:08x} "
            f"(expected 0x{EXPECTED_ORIG_PROLOGUE:08x})"
        )
    site_raws = []
    for va in CALL_SITES_VA:
        raw = va_to_raw(image, va)
        expected_bl = encode_bl(va, ORIG_CSC_VA)
        actual = image.u32(raw)
        if actual != expected_bl:
            raise pw.PatchError(
                f"Call site 0x{va:08x} has 0x{actual:08x}, expected bl 0x{ORIG_CSC_VA:08x} (0x{expected_bl:08x})"
            )
        site_raws.append((va, raw))

    # Sanity-check LUT literal still present at expected VA.
    lut_raw = va_to_raw(image, EXPECTED_LUT_VA)
    y16 = image.u32(lut_raw + 16 * 4)
    if y16 != 0x80000000:
        raise pw.PatchError(f"LUT Y[16] mismatch at 0x{EXPECTED_LUT_VA:08x}: 0x{y16:08x}")

    section_rva = pw._align(
        max(s.virtual_address + max(s.virtual_size, s.raw_size) for s in image.sections),
        image.section_alignment,
    )
    neon_va = image.image_base + section_rva
    raw_pointer = pw._align(len(image.data), image.file_alignment)
    raw_size = pw._align(len(neon_blob), image.file_alignment)

    out = bytearray(image.data)
    out += b"\x00" * (raw_pointer - len(out))
    out += neon_blob + b"\x00" * (raw_size - len(neon_blob))

    # Append section header (.neon, RX).
    struct.pack_into(
        "<8sIIIIIIHHI",
        out,
        image.section_table + 40 * len(image.sections),
        NEON_SECTION_NAME,
        len(neon_blob),
        section_rva,
        raw_size,
        raw_pointer,
        0,
        0,
        0,
        0,
        NEON_SECTION_FLAGS,
    )
    struct.pack_into("<H", out, image.pe + 6, len(image.sections) + 1)
    # SizeOfImage
    new_soi = pw._align(section_rva + len(neon_blob), image.section_alignment)
    struct.pack_into("<I", out, image.opt + 56, new_soi)
    # SizeOfCode
    struct.pack_into("<I", out, image.opt + 4, image.u32(image.opt + 4) + raw_size)

    # Redirect the two bl 0x000278c0 call sites to neon_va.
    new_bls = {}
    for va, raw in site_raws:
        insn = encode_bl(va, neon_va)
        struct.pack_into("<I", out, raw, insn)
        new_bls[f"0x{va:08x}"] = f"0x{insn:08x}"

    # Recompute PE checksum if non-zero (matching patch_waveout.py).
    checksum_offset = image.opt + 64
    had_checksum = bool(image.u32(checksum_offset))
    if had_checksum:
        struct.pack_into("<I", out, checksum_offset, pw.pe_checksum(bytes(out), checksum_offset))

    # Verify result parses cleanly.
    verified = pw.PEImage(bytes(out))
    meta = {
        "in_size": len(exe_bytes),
        "out_size": len(out),
        "in_sha256": hashlib.sha256(exe_bytes).hexdigest(),
        "out_sha256": hashlib.sha256(out).hexdigest(),
        "neon_rva": f"0x{section_rva:08x}",
        "neon_va": f"0x{neon_va:08x}",
        "neon_bytes": len(neon_blob),
        "neon_raw_size": raw_size,
        "new_size_of_image": f"0x{new_soi:08x}",
        "sections": [s.name.rstrip(b"\x00").decode("ascii", "replace") for s in verified.sections],
        "redirected_calls": new_bls,
        "checksum_updated": had_checksum,
        "checksum": f"0x{verified.u32(checksum_offset):08x}",
    }
    return bytes(out), meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, type=Path)
    ap.add_argument("--neon-bin", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    patched, meta = patch_exe(args.inp.read_bytes(), args.neon_bin.read_bytes())
    args.out.write_bytes(patched)
    for k, v in meta.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
