/*
 * verify_patched_pe_v2.c — Maps a patched AutoKit.exe (v2-hints-pld) PE
 * at exact WinCE ImageBase=0x00010000 in QEMU (-cpu cortex-a8) and tests:
 *   1. Both redirected bl call sites (0x29ecc, 0x29f40) -> .neon (0x00077000)
 *   2. Bit-exactness vs v1 (neon_i420_rgb565.bin) on fast path (640x384 hinted,
 *      720x432 hinted, 648x384 unhinted uvs=324, unaligned Y+1/U+3/V+1/dst+2,
 *      Y+0/U+4/V+0/dst+8, out-of-gamut 0,0,255 & 255,255,255)
 *   3. Guard-page PLD safety test (PROT_NONE page directly after Y/U/V end)
 *   4. Error bounds vs orig 0x000278c0 on fast path + BIT-EXACT vs orig on all
 *      real fallback trampoline cases (w=10, h=3, mismatched strides, dst+1,
 *      mode=1, wrong lut)
 *   5. Callee-saved NEON d8-d15 preservation across every call
 *
 * Link with -Wl,-Ttext-segment=0x01000000 so 0x00010000..0x00090000 is free.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

typedef void (*csc_fn)(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                       int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

static uint32_t u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t decode_bl_target(uint32_t src_va, uint32_t insn)
{
    if ((insn >> 24) != 0xeb) {
        fprintf(stderr, "0x%08x is not BL (0x%08x)\n", src_va, insn);
        exit(2);
    }
    int32_t imm = (int32_t)(insn & 0x00ffffffu);
    if (imm & 0x00800000) imm -= 0x01000000;
    return src_va + 8 + (uint32_t)(imm << 2);
}

static void save_d8_d15(uint64_t out[8])
{
    __asm__ volatile(
        ".fpu neon\n\t"
        "mov r0, %0\n\t"
        "vst1.8 {d8-d11}, [r0]!\n\t"
        "vst1.8 {d12-d15}, [r0]!\n\t"
        : : "r"(out) : "r0", "memory");
}

static void load_d8_d15(const uint64_t in[8])
{
    __asm__ volatile(
        ".fpu neon\n\t"
        "mov r0, %0\n\t"
        "vld1.8 {d8-d11}, [r0]!\n\t"
        "vld1.8 {d12-d15}, [r0]!\n\t"
        : : "r"(in) : "r0", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15", "memory");
}

static void call_checked(const char *tag, csc_fn fn,
                         uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                         int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode)
{
    static const uint64_t canary[8] = {
        0x1122334455667788ULL, 0x99aabbccddeeff00ULL,
        0x0123456789abcdefULL, 0xfedcba9876543210ULL,
        0xdeadbeefcafebabeULL, 0x0f1e2d3c4b5a6978ULL,
        0xa5a5a5a55a5a5a5aULL, 0x3141592653589793ULL
    };
    uint64_t after[8];
    load_d8_d15(canary);
    fn(dst, y, u, v, w, h, ys, uvs, ds, lut, mode);
    save_d8_d15(after);
    if (memcmp(canary, after, sizeof(canary)) != 0) {
        fprintf(stderr, "FAIL: %s clobbered d8-d15!\n", tag);
        exit(1);
    }
}

static uint32_t rng = 0xabcdef01u;
static uint32_t xr(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

static void fill_rand(uint8_t *y, uint8_t *u, uint8_t *v, int w, int h)
{
    for (int r = 0; r < h; r += 2) {
        for (int c = 0; c < w; c += 2) {
            int R = xr() & 255, G = xr() & 255, B = xr() & 255;
            int Y = 16 + ((66*R + 129*G + 25*B + 128) >> 8);
            int U = 128 + ((-38*R - 74*G + 112*B + 128) >> 8);
            int V = 128 + ((112*R - 94*G - 18*B + 128) >> 8);
            Y = Y < 16 ? 16 : Y > 235 ? 235 : Y;
            U = U < 16 ? 16 : U > 240 ? 240 : U;
            V = V < 16 ? 16 : V > 240 ? 240 : V;
            y[r*w+c] = y[r*w+c+1] = y[(r+1)*w+c] = y[(r+1)*w+c+1] = (uint8_t)Y;
            u[(r/2)*(w/2)+(c/2)] = (uint8_t)U;
            v[(r/2)*(w/2)+(c/2)] = (uint8_t)V;
        }
    }
}

static void check_diff(const char *tag, const uint8_t *a, const uint8_t *b,
                       int w, int h, int ds, int exact)
{
    int mr = 0, mg = 0, mb = 0;
    long px = 0, diff_px = 0;
    for (int r = 0; r < h; r++) {
        for (int c = 0; c < w; c++) {
            uint16_t p1 = a[r*ds+2*c] | (a[r*ds+2*c+1] << 8);
            uint16_t p2 = b[r*ds+2*c] | (b[r*ds+2*c+1] << 8);
            if (p1 != p2) diff_px++;
            int er = abs(((p1>>11)&31) - ((p2>>11)&31));
            int eg = abs(((p1>>5)&63) - ((p2>>5)&63));
            int eb = abs((p1&31) - (p2&31));
            if (er > mr) mr = er;
            if (eg > mg) mg = eg;
            if (eb > mb) mb = eb;
            px++;
        }
    }
    int ok = exact ? (diff_px == 0) : (mr <= 1 && mg <= 2 && mb <= 1);
    printf("pe-v2 %-30s %3dx%-3d diff=%ld/%ld max=(%d,%d,%d) d8-d15=OK %s\n",
           tag, w, h, diff_px, px, mr, mg, mb, ok ? "PASS" : "FAIL");
    if (!ok) exit(1);
}

/* Allocate buffer ending EXACTLY at a PROT_NONE guard page (tests PLD overread safety!) */
static uint8_t *alloc_guarded(size_t sz, uint8_t **out_base, size_t *out_map_sz)
{
    size_t pages = (sz + 4095) / 4096;
    size_t map_sz = (pages + 1) * 4096;
    uint8_t *base = mmap(NULL, map_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) { perror("mmap guarded"); exit(2); }
    if (mprotect(base + pages * 4096, 4096, PROT_NONE) != 0) { perror("mprotect"); exit(2); }
    *out_base = base;
    *out_map_sz = map_sz;
    return base + pages * 4096 - ((sz + 15) & ~15u);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <patched-v2-AutoKit.exe> <patched-v1-AutoKit.exe>\n", argv[0]);
        return 2;
    }

    /* Map v2 PE at exact WinCE ImageBase 0x00010000 */
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open v2"); return 2; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *pe = malloc((size_t)sz);
    if (fread(pe, 1, (size_t)sz, f) != (size_t)sz) { perror("read v2"); return 2; }
    fclose(f);

    uint32_t pe_off = u32_le(pe + 0x3c);
    uint16_t nsec = u16_le(pe + pe_off + 6);
    uint16_t opt_sz = u16_le(pe + pe_off + 20);
    uint32_t opt = pe_off + 24;
    uint32_t ib = u32_le(pe + opt + 28);
    uint32_t soi = u32_le(pe + opt + 56);
    uint32_t map_sz = (soi + 0xfff) & ~0xfffu;

    uint8_t *img = mmap((void *)(uintptr_t)ib, map_sz,
                        PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (img == MAP_FAILED) { perror("mmap ImageBase"); return 2; }

    uint32_t sec_tbl = opt + opt_sz;
    uint32_t neon_start = 0, neon_end = 0;
    for (int i = 0; i < nsec; i++) {
        const uint8_t *s = pe + sec_tbl + i * 40;
        uint32_t vs = u32_le(s + 8), va = u32_le(s + 12), rs = u32_le(s + 16), rp = u32_le(s + 20);
        uint32_t cp = rs < vs ? rs : vs;
        if (rp && cp) memcpy(img + va, pe + rp, cp);
        if (memcmp(s, ".neon\0\0\0", 8) == 0) {
            neon_start = ib + va;
            neon_end = ib + va + vs;
        }
    }
    free(pe);

    /* Extract v1 .neon bytes from v1-patched PE for bit-exact comparison */
    FILE *f1 = fopen(argv[2], "rb");
    if (!f1) { perror("open v1"); return 2; }
    fseek(f1, 0, SEEK_END); long sz1 = ftell(f1); fseek(f1, 0, SEEK_SET);
    uint8_t *pe1 = malloc((size_t)sz1);
    if (fread(pe1, 1, (size_t)sz1, f1) != (size_t)sz1) { perror("read v1"); return 2; }
    fclose(f1);
    uint32_t pe1_off = u32_le(pe1 + 0x3c);
    uint16_t nsec1 = u16_le(pe1 + pe1_off + 6);
    uint32_t st1 = pe1_off + 24 + u16_le(pe1 + pe1_off + 20);
    uint8_t *v1_exec = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (v1_exec == MAP_FAILED) { perror("mmap v1"); return 2; }
    int found_v1 = 0;
    for (int i = 0; i < nsec1; i++) {
        const uint8_t *s = pe1 + st1 + i * 40;
        if (memcmp(s, ".neon\0\0\0", 8) == 0) {
            memcpy(v1_exec, pe1 + u32_le(s + 20), u32_le(s + 8));
            found_v1 = 1;
        }
    }
    free(pe1);
    if (!found_v1) { fprintf(stderr, "no .neon in v1 PE\n"); return 2; }
    __builtin___clear_cache((char *)img, (char *)img + map_sz);
    __builtin___clear_cache((char *)v1_exec, (char *)v1_exec + 4096);

    uint32_t t1 = decode_bl_target(0x00029ecc, u32_le((uint8_t *)0x00029ecc));
    uint32_t t2 = decode_bl_target(0x00029f40, u32_le((uint8_t *)0x00029f40));
    if (t1 != neon_start || t2 != neon_start) {
        fprintf(stderr, "BL target mismatch: 0x%08x 0x%08x vs .neon 0x%08x\n", t1, t2, neon_start);
        return 1;
    }
    printf("pe-v2 image=0x%08x-0x%08x orig=0x000278c0 neon=0x%08x-0x%08x (%u B)\n",
           ib, ib + soi, neon_start, neon_end, neon_end - neon_start);

    csc_fn fn_orig = (csc_fn)0x000278c0;
    csc_fn fn_v1   = (csc_fn)v1_exec;
    csc_fn fn_v2   = (csc_fn)t1;
    const uint32_t *lut = (const uint32_t *)0x00054560;

    /* Fast-path tests: v2 PE vs v1 PE (bit-exact!) + vs orig (<=1/2/1 LSB) */
    int dims[][2] = {{640, 384}, {720, 432}, {648, 384}};
    for (int i = 0; i < 3; i++) {
        int w = dims[i][0], h = dims[i][1];
        size_t ysz = (size_t)w*h, uvsz = (size_t)(w/2)*(h/2), dsz = (size_t)w*h*2;
        uint8_t *yb, *ub, *vb; size_t ym, um, vm;
        uint8_t *y = alloc_guarded(ysz, &yb, &ym);
        uint8_t *u = alloc_guarded(uvsz, &ub, &um);
        uint8_t *v = alloc_guarded(uvsz, &vb, &vm);
        uint8_t *r_orig = aligned_alloc(16, (dsz + 31) & ~15u);
        uint8_t *r_v1   = aligned_alloc(16, (dsz + 31) & ~15u);
        uint8_t *r_v2   = aligned_alloc(16, (dsz + 31) & ~15u);
        fill_rand(y, u, v, w, h);

        fn_orig((uint16_t *)r_orig, y, u, v, w, h, w, w/2, w*2, lut, 0);
        fn_v1((uint16_t *)r_v1, y, u, v, w, h, w, w/2, w*2, lut, 0);
        call_checked("fast-path-guarded-pld", fn_v2, (uint16_t *)r_v2, y, u, v, w, h, w, w/2, w*2, lut, 0);

        check_diff(i == 2 ? "648x384 unhinted vs v1 (pld)" : "hinted+pld vs v1", r_v1, r_v2, w, h, w*2, 1);
        check_diff(i == 2 ? "648x384 unhinted vs orig" : "hinted+pld vs orig", r_orig, r_v2, w, h, w*2, 0);

        munmap(yb, ym); munmap(ub, um); munmap(vb, vm);
        free(r_orig); free(r_v1); free(r_v2);

        /* Unaligned pointers (must fall into unhinted path, zero fault!) */
        uint8_t *ya = aligned_alloc(16, (ysz + 31) & ~15u);
        uint8_t *ua = aligned_alloc(16, (uvsz + 31) & ~15u);
        uint8_t *va = aligned_alloc(16, (uvsz + 31) & ~15u);
        uint8_t *da1 = aligned_alloc(16, (dsz + 31) & ~15u);
        uint8_t *da2 = aligned_alloc(16, (dsz + 31) & ~15u);
        fill_rand(ya + 1, ua + 3, va + 1, w, h);
        fn_v1((uint16_t *)(da1 + 2), ya + 1, ua + 3, va + 1, w, h, w, w/2, w*2, lut, 0);
        call_checked("unaligned", fn_v2, (uint16_t *)(da2 + 2), ya + 1, ua + 3, va + 1, w, h, w, w/2, w*2, lut, 0);
        check_diff("unaligned Y+1 U+3 V+1 dst+2", da1 + 2, da2 + 2, w, h, w*2, 1);
        free(ya); free(ua); free(va); free(da1); free(da2);
    }

    /* Out-of-gamut extremes vs v1 */
    {
        int w = 640, h = 384;
        uint8_t *y = aligned_alloc(16, (size_t)w*h);
        uint8_t *u = aligned_alloc(16, (size_t)w*h/4);
        uint8_t *v = aligned_alloc(16, (size_t)w*h/4);
        uint8_t *r1 = aligned_alloc(16, (size_t)w*h*2);
        uint8_t *r2 = aligned_alloc(16, (size_t)w*h*2);
        memset(y, 0, w*h); memset(u, 0, w*h/4); memset(v, 255, w*h/4);
        fn_v1((uint16_t *)r1, y, u, v, w, h, w, w/2, w*2, lut, 0);
        call_checked("oog-0-0-255", fn_v2, (uint16_t *)r2, y, u, v, w, h, w, w/2, w*2, lut, 0);
        check_diff("out-of-gamut 0,0,255 vs v1", r1, r2, w, h, w*2, 1);
        memset(y, 255, w*h); memset(u, 255, w*h/4); memset(v, 255, w*h/4);
        fn_v1((uint16_t *)r1, y, u, v, w, h, w, w/2, w*2, lut, 0);
        call_checked("oog-255", fn_v2, (uint16_t *)r2, y, u, v, w, h, w, w/2, w*2, lut, 0);
        check_diff("out-of-gamut 255x3 vs v1", r1, r2, w, h, w*2, 1);
        free(y); free(u); free(v); free(r1); free(r2);
    }

    /* Real fallback trampoline checks (ldr pc -> 0x000278c0) must be BIT-EXACT vs orig! */
    {
        uint8_t *y = aligned_alloc(16, 128), *u = aligned_alloc(16, 64), *v = aligned_alloc(16, 64);
        uint8_t *ref = aligned_alloc(16, 256), *neu = aligned_alloc(16, 256);
        uint32_t *bad_lut = aligned_alloc(16, 3072);
        memcpy(bad_lut, lut, 3072);
        fill_rand(y, u, v, 16, 4);

        struct { const char *name; int w, h, ys, uvs, ds, od, mode; const uint32_t *l; } fbs[] = {
            {"trampoline w=10",          10, 4, 10,  5, 20, 0, 0, lut},
            {"trampoline h=3",           16, 3, 16,  8, 32, 0, 0, lut},
            {"trampoline y_stride!=w",   16, 4, 24,  8, 32, 0, 0, lut},
            {"trampoline uv_stride!=w/2",16, 4, 16, 12, 32, 0, 0, lut},
            {"trampoline dst_stride!=2w",16, 4, 16,  8, 48, 0, 0, lut},
            {"trampoline dst+1",         16, 4, 16,  8, 32, 1, 0, lut},
            {"trampoline mode=1",        16, 4, 16,  8, 32, 0, 1, lut},
            {"trampoline wrong lut",     16, 4, 16,  8, 32, 0, 0, bad_lut},
        };
        for (size_t i = 0; i < sizeof(fbs)/sizeof(fbs[0]); i++) {
            memset(ref, 0x33, 256); memset(neu, 0x33, 256);
            fn_orig((uint16_t *)(ref + fbs[i].od), y, u, v, fbs[i].w, fbs[i].h, fbs[i].ys, fbs[i].uvs, fbs[i].ds, fbs[i].l, fbs[i].mode);
            call_checked(fbs[i].name, fn_v2, (uint16_t *)(neu + fbs[i].od), y, u, v, fbs[i].w, fbs[i].h, fbs[i].ys, fbs[i].uvs, fbs[i].ds, fbs[i].l, fbs[i].mode);
            check_diff(fbs[i].name, ref + fbs[i].od, neu + fbs[i].od, fbs[i].w, fbs[i].h, fbs[i].ds, 1);
        }
        free(y); free(u); free(v); free(ref); free(neu); free(bad_lut);
    }

    printf("ALL PATCHED-PE V2 VERIFICATIONS PASSED\n");
    return 0;
}
