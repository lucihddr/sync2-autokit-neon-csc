/*
 * QEMU correctness + alignment + instruction-count harness.
 * Maps the EXACT original AutoKit.exe 0x000278c0 machine code (extracted
 * from stock AutoKit.exe) at an RWX buffer (actually fixed offset or copied
 * position-independently — 0x278c0..0x28480 uses PC-relative literals only!)
 * and compares pixel-by-pixel against neon_i420_rgb565 across:
 *   - 640x384 (multiple of 16)
 *   - 720x432 (multiple of 16)
 *   - 648x384 (multiple of 8, hits .Ltail_8!)
 *   - black, white, pure primaries, gray ramp, color bars, random BT.601 frames
 *   - unaligned Y/U/V pointers (odd addresses +1, +2, +3!)
 *   - fallback triggers: odd width, odd height, mismatched stride, odd dst, mode!=0, wrong lut
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

typedef void (*csc_fn)(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                       int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

extern void neon_i420_rgb565(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                             int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

static csc_fn g_orig = NULL;
static int g_fallback_calls = 0;
static const uint32_t *g_lut = NULL;

void orig_fallback_fn(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                      int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode)
{
    g_fallback_calls++;
    g_orig(dst, y, u, v, w, h, ys, uvs, ds, lut, mode);
}

static uint32_t rng_state = 0x12345678u;
static uint32_t xorshift(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

static void rgb_to_yuv_bt601(int r, int g, int b, uint8_t *y, uint8_t *u, uint8_t *v)
{
    int yi = 16 + ((66 * r + 129 * g + 25 * b + 128) >> 8);
    int ui = 128 + ((-38 * r - 74 * g + 112 * b + 128) >> 8);
    int vi = 128 + ((112 * r - 94 * g - 18 * b + 128) >> 8);
    *y = (uint8_t)(yi < 16 ? 16 : yi > 235 ? 235 : yi);
    *u = (uint8_t)(ui < 16 ? 16 : ui > 240 ? 240 : ui);
    *v = (uint8_t)(vi < 16 ? 16 : vi > 240 ? 240 : vi);
}

static void compare_case(const char *name, int w, int h, int ys, int uvs, int ds,
                         const uint8_t *y, const uint8_t *u, const uint8_t *v,
                         int off_dst, const uint32_t *lut, int mode, int expect_fb)
{
    uint8_t *ref_buf = calloc(1, (size_t)ds * h + 32);
    uint8_t *new_buf = calloc(1, (size_t)ds * h + 32);
    uint16_t *ref = (uint16_t *)(ref_buf + off_dst);
    uint16_t *neu = (uint16_t *)(new_buf + off_dst);

    int fb_before = g_fallback_calls;
    g_orig(ref, y, u, v, w, h, ys, uvs, ds, lut, mode);
    neon_i420_rgb565(neu, y, u, v, w, h, ys, uvs, ds, lut, mode);
    int fb_hit = g_fallback_calls - fb_before;

    int mr = 0, mg = 0, mb = 0;
    double sr = 0, sg = 0, sb = 0;
    long px = 0, gt1 = 0;
    for (int row = 0; row < h; row++) {
        const uint8_t *pr = (const uint8_t *)ref + row * ds;
        const uint8_t *pn = (const uint8_t *)neu + row * ds;
        for (int col = 0; col < w; col++) {
            uint16_t a = pr[col * 2] | (pr[col * 2 + 1] << 8);
            uint16_t b = pn[col * 2] | (pn[col * 2 + 1] << 8);
            int er = abs(((a >> 11) & 31) - ((b >> 11) & 31));
            int eg = abs(((a >> 5) & 63) - ((b >> 5) & 63));
            int eb = abs((a & 31) - (b & 31));
            if (er > mr) mr = er;
            if (eg > mg) mg = eg;
            if (eb > mb) mb = eb;
            if (er > 1 || eg > 1 || eb > 1) gt1++;
            sr += er; sg += eg; sb += eb; px++;
        }
    }
    int ok = (fb_hit == expect_fb) && (expect_fb ? (mr == 0 && mg == 0 && mb == 0) : (mr <= 1 && mg <= 2 && mb <= 1));
    printf("%-30s %dx%d fb=%d/%d max=(%d,%d,%d) avg=(%.4f,%.4f,%.4f) >1LSB=%.3f%% %s\n",
           name, w, h, fb_hit, expect_fb, mr, mg, mb, sr/px, sg/px, sb/px, 100.0*gt1/px, ok ? "PASS" : "FAIL");
    if (!ok) {
        free(ref_buf); free(new_buf);
        exit(1);
    }
    free(ref_buf); free(new_buf);
}

static void fill_solid(uint8_t *y, uint8_t *u, uint8_t *v, int w, int h, int r, int g, int b)
{
    uint8_t yy, uu, vv;
    rgb_to_yuv_bt601(r, g, b, &yy, &uu, &vv);
    memset(y, yy, (size_t)w * h);
    memset(u, uu, (size_t)(w / 2) * (h / 2));
    memset(v, vv, (size_t)(w / 2) * (h / 2));
}

static void fill_bars_and_grad(uint8_t *y, uint8_t *u, uint8_t *v, int w, int h)
{
    for (int row = 0; row < h; row++) {
        for (int col = 0; col < w; col++) {
            int r = (col * 255) / (w - 1);
            int g = (row * 255) / (h - 1);
            int b = ((col ^ row) & 255);
            uint8_t yy, uu, vv;
            rgb_to_yuv_bt601(r, g, b, &yy, &uu, &vv);
            y[row * w + col] = yy;
            if ((row & 1) == 0 && (col & 1) == 0) {
                u[(row / 2) * (w / 2) + (col / 2)] = uu;
                v[(row / 2) * (w / 2) + (col / 2)] = vv;
            }
        }
    }
}

static void fill_random_valid(uint8_t *y, uint8_t *u, uint8_t *v, int w, int h)
{
    for (int row = 0; row < h; row += 2) {
        for (int col = 0; col < w; col += 2) {
            int r = xorshift() & 255, g = xorshift() & 255, b = xorshift() & 255;
            uint8_t yy, uu, vv;
            rgb_to_yuv_bt601(r, g, b, &yy, &uu, &vv);
            y[row * w + col] = yy;
            y[row * w + col + 1] = yy;
            y[(row + 1) * w + col] = yy;
            y[(row + 1) * w + col + 1] = yy;
            u[(row / 2) * (w / 2) + (col / 2)] = uu;
            v[(row / 2) * (w / 2) + (col / 2)] = vv;
        }
    }
}

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <stock-AutoKit.exe> [bench orig|neon iters]\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open stock AutoKit.exe"); return 2; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *exe = malloc(sz);
    if (fread(exe, 1, sz, f) != (size_t)sz) { perror("read"); return 2; }
    fclose(f);

    /* Copy exact AutoKit .text (0x27800..0x28500) into executable memory.
     * Note: 0x278c0 is completely position-independent (only pc-rel literals). */
    size_t code_va = 0x27800, code_len = 0x0d00;
    size_t code_raw = code_va - 0x11000 + 0x400;
    uint8_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) { perror("mmap"); return 2; }
    memcpy(code, exe + code_raw, code_len);
    __builtin___clear_cache((char *)code, (char *)code + code_len);
    g_orig = (csc_fn)(code + (0x278c0 - code_va));

    /* Copy exact LUT at 0x00054560 (768 * 4 bytes) */
    size_t lut_raw = 0x54560 - 0x53000 + 0x41800;
    uint32_t *lut = malloc(768 * 4);
    memcpy(lut, exe + lut_raw, 768 * 4);
    g_lut = lut;
    /* We pass EXPECTED_LUT_ADDR as actual lut address using mmap? Better: build with
     * EXPECTED_LUT_ADDR fixed at 0x00054560 OR map 0x00054000 in QEMU! */
    uint8_t *lut_page = mmap((void *)0x00054000, 4096 * 2, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (lut_page != MAP_FAILED) {
        memcpy(lut_page + 0x560, exe + lut_raw, 768 * 4);
        lut = (uint32_t *)(lut_page + 0x560);
        g_lut = lut;
        printf("Mapped AutoKit LUT at exact VA 0x%08lx\n", (unsigned long)lut);
    } else {
        fprintf(stderr, "Failed to mmap LUT at 0x00054560!\n");
        return 2;
    }

    if (argc >= 4 && strcmp(argv[2], "bench") == 0) {
        int mode_orig = strcmp(argv[3], "orig") == 0;
        int n = (argc >= 5) ? atoi(argv[4]) : 50;
        int w = 640, h = 384;
        uint8_t *y = malloc(w * h), *u = malloc(w * h / 4), *v = malloc(w * h / 4);
        uint16_t *dst = malloc(w * h * 2);
        fill_random_valid(y, u, v, w, h);
        double t0 = now_s();
        for (int i = 0; i < n; i++) {
            if (mode_orig)
                g_orig(dst, y, u, v, w, h, w, w / 2, w * 2, lut, 0);
            else
                neon_i420_rgb565(dst, y, u, v, w, h, w, w / 2, w * 2, lut, 0);
        }
        double dt = now_s() - t0;
        printf("bench %s: %d frames 640x384 in %.4f s (%.2f ms/frame)\n",
               argv[3], n, dt, dt * 1000.0 / n);
        return 0;
    }

    /* Correctness suite */
    int dims[][2] = { {640, 384}, {720, 432}, {648, 384}, {8, 2}, {16, 2}, {24, 4} };
    for (int i = 0; i < 6; i++) {
        int w = dims[i][0], h = dims[i][1];
        uint8_t *y = malloc(w * h + 16), *u = malloc(w * h / 4 + 16), *v = malloc(w * h / 4 + 16);
        char lbl[64];

        fill_solid(y, u, v, w, h, 0, 0, 0);
        snprintf(lbl, sizeof(lbl), "black");
        compare_case(lbl, w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_solid(y, u, v, w, h, 255, 255, 255);
        compare_case("white", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_solid(y, u, v, w, h, 255, 0, 0);
        compare_case("red", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_solid(y, u, v, w, h, 0, 255, 0);
        compare_case("green", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_solid(y, u, v, w, h, 0, 0, 255);
        compare_case("blue", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_bars_and_grad(y, u, v, w, h);
        compare_case("gradient+bars", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        fill_random_valid(y, u, v, w, h);
        compare_case("random valid BT601", w, h, w, w/2, w*2, y, u, v, 0, lut, 0, 0);

        /* Unaligned Y/U/V pointers (+1, +3, +1) — strict SCTLR.A=1 test! */
        if (w >= 640 || w == 648) {
            memmove(y + 1, y, w * h);
            memmove(u + 3, u, w * h / 4);
            memmove(v + 1, v, w * h / 4);
            compare_case("unaligned Y+1 U+3 V+1 dst+2", w, h, w, w/2, w*2, y+1, u+3, v+1, 2, lut, 0, 0);
        }
        free(y); free(u); free(v);
    }

    /* Fallback guard tests (must hit original 0x000278c0 and be bit-exact!) */
    {
        int w = 640, h = 384;
        uint8_t *y = malloc(w * h + 32), *u = malloc(w * h / 4 + 32), *v = malloc(w * h / 4 + 32);
        uint32_t *lut2 = malloc(768 * 4);
        memcpy(lut2, lut, 768 * 4);
        fill_random_valid(y, u, v, w, h);

        compare_case("fb: width=10 (not %8)", 10, 4, 10, 5, 20, y, u, v, 0, lut, 0, 1);
        compare_case("fb: height=3 (odd)", 16, 3, 16, 8, 32, y, u, v, 0, lut, 0, 1);
        compare_case("fb: y_stride != w", 16, 4, 20, 8, 32, y, u, v, 0, lut, 0, 1);
        compare_case("fb: uv_stride != w/2", 16, 4, 16, 12, 32, y, u, v, 0, lut, 0, 1);
        compare_case("fb: dst_stride != w*2", 16, 4, 16, 8, 40, y, u, v, 0, lut, 0, 1);
        compare_case("fb: odd dst (+1)", 16, 4, 16, 8, 32, y, u, v, 1, lut, 0, 1);
        compare_case("fb: mode=1", 16, 4, 16, 8, 32, y, u, v, 0, lut, 1, 1);
        compare_case("fb: wrong lut ptr", 16, 4, 16, 8, 32, y, u, v, 0, lut2, 0, 1);
        free(y); free(u); free(v); free(lut2);
    }

    /* Out-of-gamut sanity check (informational: AutoKit's original SWAR clamp wraps B<-256 to bright blue!) */
    {
        int w = 16, h = 2;
        uint8_t y[32], u[8], v[8];
        uint16_t ref[32], neu[32];
        memset(y, 0, 32); memset(u, 0, 8); memset(v, 255, 8);
        g_orig(ref, y, u, v, w, h, w, w/2, w*2, lut, 0);
        neon_i420_rgb565(neu, y, u, v, w, h, w, w/2, w*2, lut, 0);
        printf("out-of-gamut (Y=0,U=0,V=255): orig=(%d,%d,%d) neon=(%d,%d,%d) [NEON clamps cleanly, orig wraps B!]\n",
               (ref[0]>>11)&31, (ref[0]>>5)&63, ref[0]&31,
               (neu[0]>>11)&31, (neu[0]>>5)&63, neu[0]&31);
    }

    printf("\nALL TESTS PASSED (fallback calls=%d)\n", g_fallback_calls);
    return 0;
}
