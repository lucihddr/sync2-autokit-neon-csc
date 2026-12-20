#!/usr/bin/env python3
"""Generate cscbench_blobs.h locally from the user's OWN stock AutoKit.exe
and locally assembled v1/v2 .bin kernels.

NEVER commit the generated cscbench_blobs.h to a public repository because it
embeds code and LUT bytes extracted from your proprietary AutoKit.exe binary.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

EXPECTED_ORIG_SHA256 = "2b1f16062e3be97bbe8deacc1eb493ab9207dbaba5c1dd3f043125884d6f9052"
ORIG_CODE_VA = 0x27800
ORIG_ENTRY_VA = 0x278C0
ORIG_CODE_LEN = 0x0D00
ORIG_CODE_RAW = ORIG_CODE_VA - 0x11000 + 0x400
ORIG_LUT_VA = 0x54560
ORIG_LUT_LEN = 768 * 4
ORIG_LUT_RAW = ORIG_LUT_VA - 0x53000 + 0x41800


def fmt_c_array(name: str, data: bytes) -> str:
    lines = [f"static const unsigned char {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def find_single_u32(data: bytes, target: int, label: str) -> int:
    hits = [off for off in range(0, len(data) - 3, 4) if struct.unpack_from("<I", data, off)[0] == target]
    if len(hits) != 1:
        raise RuntimeError(f"{label}: expected 1 hit for 0x{target:08x}, got {hits}")
    return hits[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--orig", required=True, type=Path, help="Path to your stock AutoKit.exe (2022.02.15-5897)")
    ap.add_argument("--bins-dir", default=Path("."), type=Path, help="Directory holding assembled v1/v2 .bin files")
    ap.add_argument("--out", default=Path("wince/cscbench_blobs.h"), type=Path, help="Output header path")
    ap.add_argument("--allow-unknown-sha256", action="store_true", help="Skip SHA-256 check on input AutoKit.exe")
    args = ap.parse_args()

    exe = args.orig.read_bytes()
    actual_sha = hashlib.sha256(exe).hexdigest()
    if not args.allow_unknown_sha256 and actual_sha != EXPECTED_ORIG_SHA256:
        raise SystemExit(
            f"Input AutoKit.exe SHA-256 mismatch:\n"
            f"  got:      {actual_sha}\n"
            f"  expected: {EXPECTED_ORIG_SHA256}"
        )

    orig_code = exe[ORIG_CODE_RAW : ORIG_CODE_RAW + ORIG_CODE_LEN]
    orig_lut = exe[ORIG_LUT_RAW : ORIG_LUT_RAW + ORIG_LUT_LEN]

    v1 = (args.bins_dir / "neon_i420_rgb565.bin").read_bytes()
    v2_nh = (args.bins_dir / "neon_v2_nohints.bin").read_bytes()
    v2_hn = (args.bins_dir / "neon_v2_hints_nopld.bin").read_bytes()
    v2_hp = (args.bins_dir / "neon_v2_hints_pld.bin").read_bytes()
    v2_l1 = (args.bins_dir / "neon_v2_l1row.bin").read_bytes()

    parts = [
        "/* Auto-generated locally by gen_cscbench_blobs.py — DO NOT COMMIT */",
        "#pragma once",
        f"#define ORIG_ENTRY_OFFSET 0x{ORIG_ENTRY_VA - ORIG_CODE_VA:x}u",
        f'#define V1_SHA256 "{hashlib.sha256(v1).hexdigest()}"',
        "",
        fmt_c_array("g_orig_code", orig_code),
        fmt_c_array("g_lut_data", orig_lut),
    ]

    for tag, blob in [
        ("V1", v1),
        ("V2_NH", v2_nh),
        ("V2_HN", v2_hn),
        ("V2_HP", v2_hp),
        ("V2_L1", v2_l1),
    ]:
        fb_off = find_single_u32(blob, ORIG_ENTRY_VA, f"{tag} fb")
        lut_off = find_single_u32(blob, ORIG_LUT_VA, f"{tag} lut")
        parts.append(f"#define {tag}_FB_OFF  0x{fb_off:x}u")
        parts.append(f"#define {tag}_LUT_OFF 0x{lut_off:x}u")
        parts.append(fmt_c_array(f"g_{tag.lower()}_code", blob))
        parts.append("")
        print(f"{tag:6s}: {len(blob):4d} B  sha256={hashlib.sha256(blob).hexdigest()[:16]}...  fb=0x{fb_off:x}  lut=0x{lut_off:x}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(parts) + "\n")
    print(f"Wrote {args.out} ({args.out.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
