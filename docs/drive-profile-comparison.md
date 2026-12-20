# Real-Car `drive.log` Profile Comparison (`orig` vs `v1` vs `v2-hints-pld`)

Hardware: Ford SYNC 2 GenII APIM, Freescale i.MX51 single-core Cortex-A8 (~599 MHz),
Windows CE 6.0, 800x480 16-bit display, Carlinkit CPC200-CCPA at `640x384@15 fps`
with `ce-neon-safe` FFmpeg decoder.

> **Controlled speedup vs sampling profiler:** For exact kernel-to-kernel speedup,
> rely on `s2amcscbench` in [`cscbench-results.txt`](cscbench-results.txt):
> `10.45 ms -> 8.05 ms -> 3.11 ms avg / 3.01 ms med / 2.55 ms min` (`3.36x` vs `orig`,
> `2.59x` vs `v1`, vs `~2.44 ms` scaled `memcpy` floor).
> The `drive.log` tables below serve as real-car confirmation under live CarPlay traffic.

## Summary Table

| Metric | `orig` (scalar) | `v1` (`[sp]` spill) | `v2-hints-pld` (full steady) | `v2-hints-pld` (pre-NK burst) |
|---|---:|---:|---:|---:|
| Snapshots (`load` / `where`, `n=40`/snap) | 24 / 23 (`n=920`) | 16 / 16 (`n=640`) | 21 / 21 (`n=840`) | 14 / 14 (`n=560`) |
| Active / Wait (`80130ac0`) | 644 / 276 (30.0%) | 528 / 112 (17.5%) | 580 / 260 (31.0%) | 370 / 190 (33.9%) |
| Total CPU avg | 96.17% | 97.81% | 95.90% | 94.93% |
| `AutoKit.exe` avg | 40.17% | 46.50% | 36.19% | 36.00% |
| `AK p252` avg | 35.58% | 42.25% | 31.57% | 31.29% |
| `Desktop.exe` avg | 19.00% | 12.50% | 19.00% | 19.50% |
| `NK.EXE` avg (`p123` avg / max) | 22.83% (6.0% / 9%) | 24.44% (6.4% / 10%) | 28.43% (11.1% / 28%) | 25.00% (6.3% / 9%) |
| `udevice.exe` avg | 7.08% | 7.12% | 5.71% | 8.00% |
| Clock avg (min-max MHz) | 596.4 (534-600) | 599.1 (599-600) | 594.3 (564-599) | 599.0 (599-599) |
| **CSC LR** (`%` of active `p252`) | 158/644 (**24.53%**) | 114/528 (**21.59%**) | 51/580 (**8.79%**) | 35/370 (**9.46%**) |
| CSC LR absent from top-8 | 2/23 snaps | 0/16 snaps | 5/21 snaps | 3/14 snaps |
| **Implied total-CPU share** (`AK_p252 * CSC_LR`) | **~8.7%** | **~9.1%** | **~2.8%** | **~3.0%** |
| CSC / `.neon` PC (`%` of active `p252`)* | 123/644 (19.10%) | 81/528 (15.34%) | 24/580 (4.14%) | 18/370 (4.86%) |
| `.neon` PC absent from top-8 | n/a | 1/16 snaps | 7/21 snaps | 4/14 snaps |
| `avcodec` `0x44cf*` / `0x44d0*` / all (`%` of active `p252`) | 6.4% / **9.9%** / 21.9% | 6.4% / **19.3%** / 29.9% | 5.7% / **21.6%** / 32.6% | 5.4% / **20.0%** / 31.4% |
| `lr=0x44e61040` (H.264 CABAC, `%` of active `p252`) | 15.06% | 21.40% | 24.31% | 22.70% |

## Methodological Caveats

1. **Top-8 bucket truncation (`*`):** `s2amdrive.exe`'s `where|` output only logs the
   top-8 PC and LR buckets per 40-sample snapshot. Once `v2-hints-pld` became fast,
   its individual 64-byte PC buckets frequently fell out of the top-8 (7/21 snapshots),
   biasing the observed `.neon` PC share downward (`15.34% -> 4.14%`).
   `CSC LR` (`24.53% -> 21.59% -> 8.79%` full / `9.46%` pre-NK) and implied total-CPU
   share (`~8.7%` orig / `~9.1%` v1 -> `~2.8-3.0%` v2, **~6 pp of 600 MHz CPU freed**)
   are the cleaner real-car comparisons, though `CSC LR` also fell out of the top-8 in
   5/21 `v2` full snapshots (3/14 pre-NK, 2/23 `orig`, 0/16 `v1`), likely pulling the
   `v2` figures slightly downward.
2. **Workload shift in `orig` vs `v1`/`v2`:** The `orig` capture had substantially lighter
   H.264 CABAC decode activity (`44d0`: `9.94%`) than `v1` (`19.32%`) and `v2` (`21.55%`
   full / `20.00%` pre-NK), so raw `AK p252` deltas across `orig` are workload-dependent.
   `v1` and `v2` had comparable CABAC load (`19.32%` vs `20.00-21.55%`).
3. **Clock dips during the `NK.EXE p123` burst:** During `v2`'s brief `NK.EXE p123`
   spike (up to 28%), `sample_clock()` reported `564-582 MHz`. Inspection of raw tick
   counts showed the short 8192-round loop remained flat at `7004-7005` ticks while only
   the 16384-round loop stretched (`14206-14436` vs baseline `13996` ticks). That indicates
   **preemption on the `BELOW_NORMAL` measurement thread**, not thermal/DVFS throttling.
4. **`.neon` 64-byte PC bucket histogram:**
   - `v1` (81 hits): `+0x0c0:2  +0x100:14  +0x140:2  +0x180:17  +0x1c0:22  +0x200:24`
     (clustered tightly around the four `vst1.8/vld1.8 {d30}, [sp]` replay stalls)
   - `v2` full (24 hits): `+0x0c0:8  +0x100:3  +0x140:6  +0x180:4  +0x200:3`
   - `v2` pre-NK (18 hits): `+0x0c0:4  +0x100:3  +0x140:6  +0x180:3  +0x200:2`
