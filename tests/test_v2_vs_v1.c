/*
 * QEMU bit-exactness verification: v2 (nohints, hints-nopld, hints-pld, l1row)
 * vs v1 (akneon-6eb6) and vs orig AutoKit.exe 0x000278c0 (for fallbacks).
 *
 * Also checks:
 *   - 648x384 (uv_stride = 324, odd mod 8 -> MUST take unhinted path, zero fault)
 *   - Unaligned Y+1, U+3, V+1, dst+2 (MUST take unhinted path, zero fault)
 *   - Out-of-gamut Y=0, U=0, V=255
 *   - All fallback guards (w=10, h=3, wrong strides, dst+1, mode=1, wrong lut)
 *   - Callee-saved NEON register d8-d15 preservation across every call
 *   - v2-l1row with dst_stride=0 writing row 0 cleanly inside a 1,280 B buffer
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

typedef void (*csc_fn)(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                       int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

extern void neon_i420_rgb565(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                             int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);
extern void neon_v2_nohints(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                            int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);
extern void neon_v2_hints_nopld(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                                int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);
extern void neon_v2_hints_pld(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                              int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);
extern void neon_v2_l1row(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                          int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

static csc_fn g_orig = NULL;
static int g_fallback_calls = 0;

void orig_fallback_fn(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                      int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode)
{
    g_fallback_calls++;
    g_orig(dst, y, u, v, w, h, ys, uvs, ds, lut, mode);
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

static uint32_t rng_state = 0x9e3779b9u;
static uint32_t xorshift(void)
{
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    rng_state = x;
    return x;
}

static void fill_bars_grad_rand(uint8_t *y, uint8_t *u, uint8_t *v, int w, int h, int mode)
{
    for (int r = 0; r < h; r++) {
        for (int c = 0; c < w; c++) {
            if (mode == 0) {
                y[r * w + c] = (uint8_t)(16 + ((c * 219) / (w - 1)));
            } else if (mode == 1) {
                y[r * w + c] = (uint8_t)(xorshift() & 0xff);
            } else {
                y[r * w + c] = (uint8_t)((c * 3 + r * 5) & 0xff);
            }
        }
    }
    int uw = w / 2, uh = h / 2;
    for (int r = 0; r < uh; r++) {
        for (int c = 0; c < uw; c++) {
            if (mode == 0) {
                u[r * uw + c] = (uint8_t)(16 + ((r * 224) / (uh > 1 ? uh - 1 : 1)));
                v[r * uw + c] = (uint8_t)(240 - ((c * 224) / (uw > 1 ? uw - 1 : 1)));
            } else if (mode == 1) {
                u[r * uw + c] = (uint8_t)(xorshift() & 0xff);
                v[r * uw + c] = (uint8_t)(xorshift() & 0xff);
            } else {
                u[r * uw + c] = (uint8_t)((c * 7 + r * 11) & 0xff);
                v[r * uw + c] = (uint8_t)((c * 13 + r * 3) & 0xff);
            }
        }
    }
}

static void call_and_check_dregs(const char *tag, csc_fn fn,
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
        fprintf(stderr, "FAIL: %s clobbered callee-saved d8-d15!\n", tag);
        exit(1);
    }
}

static int diff_count(const uint8_t *a, const uint8_t *b, int w, int h, int ds)
{
    int diffs = 0;
    for (int r = 0; r < h; r++) {
        const uint8_t *pa = a + r * ds;
        const uint8_t *pb = b + r * ds;
        if (memcmp(pa, pb, (size_t)w * 2) != 0) {
            for (int c = 0; c < w; c++) {
                uint16_t x = pa[2*c] | (pa[2*c+1] << 8);
                uint16_t y = pb[2*c] | (pb[2*c+1] << 8);
                if (x != y) diffs++;
            }
        }
    }
    return diffs;
}

static void check_case(const char *name, int w, int h, int ys, int uvs, int ds,
                       int oy, int ou, int ov, int od,
                       const uint32_t *lut, int mode, int pattern, int expect_fb)
{
    size_t y_sz = (size_t)ys * h + 64;
    size_t uv_sz = (size_t)uvs * ((h + 1) / 2) + 64;
    size_t d_sz = (size_t)ds * h + 64;

    uint8_t *yb = aligned_alloc(16, (y_sz + 15) & ~15);
    uint8_t *ub = aligned_alloc(16, (uv_sz + 15) & ~15);
    uint8_t *vb = aligned_alloc(16, (uv_sz + 15) & ~15);
    uint8_t *db_ref = aligned_alloc(16, (d_sz + 15) & ~15);
    uint8_t *db_nh  = aligned_alloc(16, (d_sz + 15) & ~15);
    uint8_t *db_hn  = aligned_alloc(16, (d_sz + 15) & ~15);
    uint8_t *db_hp  = aligned_alloc(16, (d_sz + 15) & ~15);
    memset(yb, 0xaa, y_sz); memset(ub, 0xbb, uv_sz); memset(vb, 0xcc, uv_sz);
    memset(db_ref, 0x55, d_sz); memset(db_nh, 0x55, d_sz);
    memset(db_hn, 0x55, d_sz);  memset(db_hp, 0x55, d_sz);

    uint8_t *yp = yb + oy, *up = ub + ou, *vp = vb + ov;
    uint16_t *dr = (uint16_t *)(db_ref + od);
    uint16_t *dn = (uint16_t *)(db_nh + od);
    uint16_t *dh = (uint16_t *)(db_hn + od);
    uint16_t *dp = (uint16_t *)(db_hp + od);

    if (pattern == 3) {
        /* Out-of-gamut extreme */
        memset(yp, 0, (size_t)ys * h);
        memset(up, 0, (size_t)uvs * ((h + 1) / 2));
        memset(vp, 255, (size_t)uvs * ((h + 1) / 2));
    } else if (pattern == 4) {
        /* Extreme white/high */
        memset(yp, 255, (size_t)ys * h);
        memset(up, 255, (size_t)uvs * ((h + 1) / 2));
        memset(vp, 255, (size_t)uvs * ((h + 1) / 2));
    } else {
        fill_bars_grad_rand(yp, up, vp, w, h, pattern);
    }

    int fb0 = g_fallback_calls;
    if (expect_fb) {
        g_orig(dr, yp, up, vp, w, h, ys, uvs, ds, lut, mode);
    } else {
        neon_i420_rgb565(dr, yp, up, vp, w, h, ys, uvs, ds, lut, mode);
    }
    int fb_v1 = 0;
    if (!expect_fb) fb_v1 = g_fallback_calls - fb0;

    int fb1 = g_fallback_calls;
    call_and_check_dregs("v2-nohints", neon_v2_nohints, dn, yp, up, vp, w, h, ys, uvs, ds, lut, mode);
    int fb_nh = g_fallback_calls - fb1;

    int fb2 = g_fallback_calls;
    call_and_check_dregs("v2-hints-nopld", neon_v2_hints_nopld, dh, yp, up, vp, w, h, ys, uvs, ds, lut, mode);
    int fb_hn = g_fallback_calls - fb2;

    int fb3 = g_fallback_calls;
    call_and_check_dregs("v2-hints-pld", neon_v2_hints_pld, dp, yp, up, vp, w, h, ys, uvs, ds, lut, mode);
    int fb_hp = g_fallback_calls - fb3;

    int d_nh = diff_count(db_ref + od, db_nh + od, w, h, ds);
    int d_hn = diff_count(db_ref + od, db_hn + od, w, h, ds);
    int d_hp = diff_count(db_ref + od, db_hp + od, w, h, ds);
    int guard_ok = (fb_v1 == 0 && fb_nh == expect_fb && fb_hn == expect_fb && fb_hp == expect_fb);
    int ok = guard_ok && d_nh == 0 && d_hn == 0 && d_hp == 0;

    printf("%-28s %3dx%-3d fb=%d/%d/%d(exp %d) diff=(%d,%d,%d) d8-d15=OK %s\n",
           name, w, h, fb_nh, fb_hn, fb_hp, expect_fb, d_nh, d_hn, d_hp, ok ? "PASS" : "FAIL");
    if (!ok) exit(1);

    free(yb); free(ub); free(vb); free(db_ref); free(db_nh); free(db_hn); free(db_hp);
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    if (argc < 2) {
        fprintf(stderr, "usage: %s <stock-AutoKit.exe>\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("open"); return 2; }
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    uint8_t *pe = malloc((size_t)fsz);
    if (fread(pe, 1, (size_t)fsz, fp) != (size_t)fsz) { perror("read"); return 2; }
    fclose(fp);

    /* Extract orig 0x00027800..0x00028500 (file off 0x16c00, len 0xd00) into RWX */
    size_t code_va = 0x27800, code_len = 0xd00;
    uint8_t *exec = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (exec == MAP_FAILED) { perror("mmap"); return 2; }
    memcpy(exec, pe + (code_va - 0x11000 + 0x400), code_len);
    __builtin___clear_cache((char *)exec, (char *)exec + code_len);
    g_orig = (csc_fn)(exec + (0x278c0 - code_va));

    /* Extract 0x00054560 LUT (file off 0x42d60, 3072 B) */
    uint32_t *lut = aligned_alloc(16, 3072);
    memcpy(lut, pe + (0x54560 - 0x53000 + 0x41800), 3072);
    uint32_t *bad_lut = aligned_alloc(16, 3072);
    memcpy(bad_lut, lut, 3072);
    free(pe);

    /* Wait: patchEXPECTED_LUT_ADDR at compile time? Use -DEXPECTED_LUT_ADDR? No, dynamic!
     * Pass lut pointer by reading our symbol? We compile with -DBENCH_LUT_SYM?
     * Even cleaner: our test compiles v1 & v2 with -DEXPECTED_LUT_ADDR pointing to fixed mmap! */
    const uint32_t *fixed_lut = (const uint32_t *)0x00054560;
    uint8_t *lut_map = mmap((void *)0x00054000, 0x2000, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (lut_map == MAP_FAILED) { perror("mmap fixed lut"); return 2; }
    memcpy((void *)fixed_lut, lut, 3072);

    printf("Testing BIT-EXACTNESS v2 vs v1 (and fallbacks vs orig 0x278c0):\n");
    check_case("640x384 grad/bars (hinted)",  640, 384, 640, 320, 1280, 0, 0, 0, 0, fixed_lut, 0, 0, 0);
    check_case("640x384 random (hinted)",     640, 384, 640, 320, 1280, 0, 0, 0, 0, fixed_lut, 0, 1, 0);
    check_case("640x384 stress (hinted)",     640, 384, 640, 320, 1280, 0, 0, 0, 0, fixed_lut, 0, 2, 0);
    check_case("720x432 grad/bars (hinted)",  720, 432, 720, 360, 1440, 0, 0, 0, 0, fixed_lut, 0, 0, 0);
    check_case("720x432 random (hinted)",     720, 432, 720, 360, 1440, 0, 0, 0, 0, fixed_lut, 0, 1, 0);
    check_case("648x384 (uvs=324,unhinted)",  648, 384, 648, 324, 1296, 0, 0, 0, 0, fixed_lut, 0, 0, 0);
    check_case("648x384 random (unhinted)",   648, 384, 648, 324, 1296, 0, 0, 0, 0, fixed_lut, 0, 1, 0);
    check_case("640x384 Y+1 U+3 V+1 dst+2",   640, 384, 640, 320, 1280, 1, 3, 1, 2, fixed_lut, 0, 1, 0);
    check_case("640x384 Y+0 U+4 V+0 dst+8",   640, 384, 640, 320, 1280, 0, 4, 0, 8, fixed_lut, 0, 1, 0);
    check_case("640x384 out-of-gamut 0,0,255",640, 384, 640, 320, 1280, 0, 0, 0, 0, fixed_lut, 0, 3, 0);
    check_case("640x384 out-of-gamut 255x3",  640, 384, 640, 320, 1280, 0, 0, 0, 0, fixed_lut, 0, 4, 0);
    check_case("8x2 tail-only",                 8,   2,   8,   4,   16, 0, 0, 0, 0, fixed_lut, 0, 1, 0);
    check_case("24x4 col16+tail",              24,   4,  24,  12,   48, 0, 0, 0, 0, fixed_lut, 0, 1, 0);

    /* Fallback cases -> must hit orig_fallback_fn AND match orig 100% bit-exact */
    check_case("FB w=10 (not mod 8)",          10,   4,  10,   5,   20, 0, 0, 0, 0, fixed_lut, 0, 1, 1);
    check_case("FB h=3 (odd height)",          16,   3,  16,   8,   32, 0, 0, 0, 0, fixed_lut, 0, 1, 1);
    check_case("FB y_stride mismatch",         16,   4,  32,   8,   32, 0, 0, 0, 0, fixed_lut, 0, 1, 1);
    check_case("FB uv_stride mismatch",        16,   4,  16,  16,   32, 0, 0, 0, 0, fixed_lut, 0, 1, 1);
    check_case("FB dst_stride mismatch",       16,   4,  16,   8,   64, 0, 0, 0, 0, fixed_lut, 0, 1, 1);
    check_case("FB dst+1 (odd addr)",          16,   4,  16,   8,   32, 0, 0, 0, 1, fixed_lut, 0, 1, 1);
    check_case("FB mode=1",                    16,   4,  16,   8,   32, 0, 0, 0, 0, fixed_lut, 1, 1, 1);
    check_case("FB wrong lut ptr",             16,   4,  16,   8,   32, 0, 0, 0, 0, bad_lut,   0, 1, 1);

    /* Check v2-l1row writes row 0 cleanly inside a 1,280 B buffer (no overflow!) */
    {
        uint8_t *yb = aligned_alloc(16, 640 * 384);
        uint8_t *ub = aligned_alloc(16, 320 * 192);
        uint8_t *vb = aligned_alloc(16, 320 * 192);
        uint8_t *ref = aligned_alloc(16, 640 * 384 * 2);
        uint8_t *l1buf = aligned_alloc(16, 1280 + 64);
        memset(l1buf, 0xA5, 1280 + 64);
        fill_bars_grad_rand(yb, ub, vb, 640, 384, 0);
        neon_i420_rgb565((uint16_t *)ref, yb, ub, vb, 640, 384, 640, 320, 1280, fixed_lut, 0);
        call_and_check_dregs("v2-l1row", neon_v2_l1row,
                             (uint16_t *)l1buf, yb, ub, vb, 640, 384, 640, 320, 0, fixed_lut, 0);
        int last_ok = (memcmp(l1buf, ref + 383 * 1280, 1280) == 0);
        int guard_ok = 1;
        for (int i = 1280; i < 1280 + 64; i++) if (l1buf[i] != 0xA5) guard_ok = 0;
        printf("%-28s %3dx%-3d last_row_match=%d guard_64B=%d d8-d15=OK %s\n",
               "v2-l1row dst_stride=0", 640, 384, last_ok, guard_ok, (last_ok && guard_ok) ? "PASS" : "FAIL");
        if (!last_ok || !guard_ok) return 1;
        free(yb); free(ub); free(vb); free(ref); free(l1buf);
    }

    printf("ALL BIT-EXACT CHECKS PASSED!\n");
    return 0;
}
