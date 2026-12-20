# sync2-autokit-neon-csc

Alignment-safe ARMv7 NEON `I420 -> RGB565` color-space conversion kernel, PE section
patcher, QEMU verification suite, and standalone WinCE Cortex-A8 microbenchmark for
Carlinkit `AutoKit.exe` (`2022.02.15-5897`) on **Ford SYNC 2** (Freescale i.MX51,
single-core Cortex-A8 @ 599 MHz, Windows CE 6.0).

> **Disclaimer:** This repository contains **no proprietary binaries, DLLs, firmware,
> extracted machine code, lookup tables, or USB update packages**. You must supply your
> own stock `AutoKit.exe` (`369,664 B`, SHA-256
> `2b1f16062e3be97bbe8deacc1eb493ab9207dbaba5c1dd3f043125884d6f9052`) and generate
> `wince/cscbench_blobs.h` locally.

## Controlled Benchmark Results (`s2amcscbench.exe` on Real i.MX51 Silicon)

Measured at `640x384` (200 frames, 20x10 batches, 5 warmup, 8 MHz `QueryPerformanceCounter`)
writing into a real top-down 16-bit RGB565 `CreateDIBSection` (see
[`docs/cscbench-results.txt`](docs/cscbench-results.txt)):

| Variant | Avg (ms/frame) | Med | Min | vs `orig` | vs `v1` | Notes |
|---|---:|---:|---:|---:|---:|---|
| `(a)` `orig` scalar (`0x000278c0`) | 10.45 | 10.20 | 9.33 | 1.00x | 0.77x | Stock BT.601 Bayer-dithered scalar C |
| `(b)` `v1` `.neon` | 8.05 | 7.77 | 7.44 | 1.29x | 1.00x | `vst1.8/vld1.8 {d30}, [sp]` stall inside loop |
| `(c)` `v2-nohints` | 3.58 | 3.54 | 2.95 | 2.91x | 2.24x | Zero `[sp]` spills, 2-row interleaved |
| `(d)` `v2-hints-nopld` | 3.48 | 3.52 | 2.78 | 3.00x | 2.31x | + guarded `:128`/`:64` alignment hints |
| **`(e)` `v2-hints-pld`** | **3.11** | **3.01** | **2.55** | **3.36x** | **2.59x** | **+ `pld` prefetching (shipped kernel)** |
| `(f)` `v2-hints-nopld -> malloc` | 3.50 | 3.45 | 2.97 | 2.98x | 2.29x | Matches DIB (proves cached write-back RAM) |
| `(g)` `v2-l1row` (1,280 B) | 3.22 | 3.23 | 2.56 | 3.24x | 2.49x | L1-resident dst row (`dst_stride=0`); Y/U/V still read from DRAM |

`bitexact_check: PASS` (`v1 == v2-nohints == v2-hints-nopld == v2-hints-pld == v2-RAM`, checksum `0xaea1e4d6`);
speedup ratios are printed by `s2amcscbench` from unrounded timings. Note that `(g)` only keeps the
1,280 B destination row in L1 while `Y/U/V` still stream from DRAM; trailing `(e)` (`3.22` vs `3.11 ms`)
likely reflects `pld` prefetching (if built without `USE_PLD=1`) and DRAM read streaming.

Raw 491,520 B bandwidth on the same unit (binary `MiB/s`; printed as `MB/s` in raw log):
- `memset`: `1.53 ms` DIB (`306.4 MiB/s`) vs `1.52 ms` `malloc` (`307.4 MiB/s`)
- `memcpy`: `2.79 ms` DIB (`167.8 MiB/s`) vs `2.83 ms` `malloc` (`165.5 MiB/s`)
- `neon-vst1`: `1.46 ms` DIB (`319.1 MiB/s`) vs `1.50 ms` `malloc` (`312.3 MiB/s`)

Scaling `memcpy` to `640x384` `I420 -> RGB565` (~860 KB touched) gives a **`~2.44 ms`
memory floor**, placing `v2-hints-pld` (`3.11 ms` avg, `2.55 ms` min) near the i.MX51 ceiling.

## Story: Why `v1` Stalled and How `v2` Fixed It

1. **The hidden hotspot:** `AutoKit.exe` spends a large slice of its video thread inside
   `0x000278c0`, a scalar BT.601 limited-range Bayer-dithered `I420 -> RGB565` converter
   with zero NEON/VFP instructions in `.text`. (Separately, `Uigeardll2.dll` logs
   `SJXEffect888.cpp(50): IsHaveNeon() = 0` — that comes from AutoKit's UI effects library, **not** the video decode/CSC path.)
2. **Why `v1` (`asm/neon_i420_rgb565.S`) only hit `1.29x`:** To avoid saving `d8-d15`,
   `v1` spilled `R8` to `[sp]` via `vst1.8 {d30}, [sp]` -> 4 instructions -> `vld1.8 {d30}, [sp]`
   four times per 32-pixel iteration. On in-order Cortex-A8 that triggered severe
   store-to-load replay stalls.
3. **Why `v2` (`asm/neon_i420_rgb565_v2.S`) hit `3.36x` vs `orig` / `2.59x` vs `v1`:**
   - Saves/restores `d8-d15` **once** in prologue/epilogue using unhinted byte-element
     `vst1.8`/`vld1.8` (safe under AAPCS 8-byte stack alignment and `SCTLR.A=1`).
   - **Zero `[sp]` accesses** in hot loops and tails; 2-row interleaved top/bottom
     pipeline with zero-`vmov` `{d12,d13}` / `{d14,d15}` RGB565 packing.
   - Strict runtime alignment-hint guard: `:128` (`dst`) and `:64` (`Y`) require
     `((r0 | r1 | y_stride | dst_stride) & 15) == 0`; `:64` (`U`/`V`) require
     `((r2 | r3 | uv_stride) & 7) == 0` (handles e.g. `648x384` where `uv_stride = 324`).
   - `pld` prefetching on `Y0`, `Y1`, `U`, and `V`.
   - Exact same BT.601 limited-range integer math as `v1` (bias `+224/64 = +3.5`) ->
     **bit-exact** against `v1` (`bitexact_check: PASS`, `0xaea1e4d6`; `orig` differs due to Bayer dithering)
     and guarded fallback directly to `0x000278c0`.

## Real-Car Confirmation (`drive.log`)

Full table and caveats in [`docs/drive-profile-comparison.md`](docs/drive-profile-comparison.md):
- **`CSC LR` share** of active `AutoKit p252`: `24.53%` (`orig`) -> `21.59%` (`v1`) ->
  **`8.79%`** (`v2` full steady) / **`9.46%`** (`v2` pre-NK burst).
- **Implied total-CPU share** (`AK_p252 * CSC_LR`): `~8.7%` (`orig`) / `~9.1%` (`v1`) ->
  **`~2.8-3.0%`** (`v2`), **~6 percentage points** of the 600 MHz CPU freed (`CSC LR` also fell out of the
  top-8 in 5/21 `v2` snapshots vs 0/16 `v1`).
- **Profiler caveats:** `where|` only records the top-8 PC/LR buckets per 40-sample
  snapshot, so `.neon` PC drops (`15.34% -> 4.14%`, absent in 7/21 snapshots) are biased
  downward by truncation. `orig` also ran lighter H.264 CABAC (`44d0`: `9.94%`) than `v1`
  (`19.32%`) and `v2` (`20.00-21.55%`). Brief `564-582 MHz` clock readings during an
  `NK.EXE p123` spike were measurement-thread preemption (short 8192-round loop stayed flat
  at `7004-7005` ticks).

## Repository Layout

- `asm/neon_i420_rgb565.S` — `v1` NEON kernel (reference documenting `[sp]` stall)
- `asm/neon_i420_rgb565_v2.S` — `v2` NEON kernel (`USE_HINTS`, `USE_PLD`, `ALLOW_ZERO_DST_STRIDE`)
- `tools/patch_autokit_neon.py` — appends `.neon` RX section & redirects both `bl 0x278c0` sites
- `tools/gen_cscbench_blobs.py` — generates `wince/cscbench_blobs.h` locally (never commit it)
- `tools/build_cscbench_job.py` — builds read-only `s2am` benchmark job
- `tools/build_v2_jobs.py` — builds safe `v1`/`orig -> v2` upgrade & stock rollback jobs
- `wince/s2amcscbench.c` — standalone `COREDLL`-only WinCE ARM microbenchmark
- `wince/s2amakswap.c` — SHA-256 verified WinCE swap/rollback helper (CLI args via MortScript `RunWait`)
- `wince/s2amakswap2.c` — config-file `v1`/`orig -> v2` upgrade & rollback helper (avoids MortScript quoting bugs)
- `tests/` — QEMU harnesses (`test_harness.c`, `test_v2_vs_v1.c`, `verify_patched_pe*.c`)
- `docs/` — benchmark summary and 3-way `drive.log` analysis

## External Dependencies

- **CeGCC 9.3.0** (`arm-mingw32ce-gcc` / `arm-mingw32ce-strip`, e.g. ENLYZE Windows CE ARM Docker image)
- **QEMU ARM user-mode** (`qemu-arm -cpu cortex-a8`) + `arm-linux-gnueabi-gcc` for local verification
- **`ford-sync-2-carplay` (`s2am`)** and **`SyncExtPack`** (external checkouts passed via CLI args)
  - Note: `s2am/job.py` enforces `JOB_ID = r"\d{8}-\d{6}-[a-z]{2,8}-[0-9a-f]{4}"`
    (lowercase ASCII letters only, length 2-8, no digits — hence `akneonb` / `akundob`).

## Quick Workflow (Local Build)

1. Assemble `v2-hints-pld` with CeGCC:
   ```sh
   arm-mingw32ce-gcc -c -DUSE_HINTS=1 -DUSE_PLD=1 -DFN_NAME=neon_v2_hints_pld \
     -o neon_v2_hints_pld.o asm/neon_i420_rgb565_v2.S
   arm-mingw32ce-objcopy -O binary -j .text neon_v2_hints_pld.o neon_v2_hints_pld.bin
   ```
2. Patch your own stock `AutoKit.exe`:
   ```sh
   S2AM_REPO=/path/to/ford-sync-2-carplay \
   python3 tools/patch_autokit_neon.py \
     --in /path/to/stock-AutoKit.exe \
     --neon-bin neon_v2_hints_pld.bin \
     --out /path/to/patched-v2-AutoKit.exe
   ```
3. Verify in QEMU (`tests/test_v2_vs_v1.c`, `tests/verify_patched_pe_v2.c` — includes
   `PROT_NONE` guard pages right after Y/U/V planes, `d8-d15` preservation, and real
   fallback trampoline checks).
4. Optional benchmark: run `tools/gen_cscbench_blobs.py --orig /path/to/stock-AutoKit.exe`,
   build `wince/s2amcscbench.c` (`-O2 -Wall -Wextra -Werror`), and package with
   `tools/build_cscbench_job.py --serial <SERIAL> --s2am-repo ... --upstream ... --helper ...`.
5. Build upgrade + stock rollback jobs with `tools/build_v2_jobs.py`:
   ```sh
   python3 tools/build_v2_jobs.py \
     --serial <SERIAL> \
     --s2am-repo /path/to/ford-sync-2-carplay \
     --upstream /path/to/syncextpack \
     --orig /path/to/stock-AutoKit.exe \
     --v2 /path/to/patched-v2-AutoKit.exe \
     --helper /path/to/s2amakswap2.exe
   ```
   (Pass `--backup-path` if upgrading from `v1` with an existing verified stock backup.)

## License

[MIT](LICENSE)
