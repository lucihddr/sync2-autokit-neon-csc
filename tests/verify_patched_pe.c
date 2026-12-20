/*
 * Verifies an ACTUAL patched AutoKit.exe PE binary in QEMU by mapping its
 * .text, .rdata, .data, and .neon sections at their exact WinCE virtual
 * addresses (ImageBase = 0x00010000) and executing the real redirected
 * bl target (.neon) AND the real fallback trampoline (ldr pc -> 0x000278c0).
 *
 * Link with -Wl,-Ttext-segment=0x01000000 so 0x00010000..0x00080000 is free.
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

static void check_err(const char *tag, const uint8_t *ref, const uint8_t *neu,
                      int w, int h, int ds, int exact)
{
    int mr = 0, mg = 0, mb = 0;
    double sr = 0, sg = 0, sb = 0;
    long n = 0;
    for (int r = 0; r < h; r++) {
        for (int c = 0; c < w; c++) {
            uint16_t a = ref[r*ds+2*c] | (ref[r*ds+2*c+1] << 8);
            uint16_t b = neu[r*ds+2*c] | (neu[r*ds+2*c+1] << 8);
            int er = abs(((a>>11)&31) - ((b>>11)&31));
            int eg = abs(((a>>5)&63) - ((b>>5)&63));
            int eb = abs((a&31) - (b&31));
            if (er > mr) mr = er;
            if (eg > mg) mg = eg;
            if (eb > mb) mb = eb;
            sr += er; sg += eg; sb += eb; n++;
        }
    }
    int ok = exact ? (mr == 0 && mg == 0 && mb == 0) : (mr <= 1 && mg <= 2 && mb <= 1);
    printf("pe-verify %-28s %dx%d max=(%d,%d,%d) avg=(%.4f,%.4f,%.4f) %s\n",
           tag, w, h, mr, mg, mb, sr/n, sg/n, sb/n, ok ? "PASS" : "FAIL");
    if (!ok) exit(1);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <patched-AutoKit.exe> [bench orig|neon iters]\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open"); return 2; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *pe = malloc(sz);
    if (fread(pe, 1, sz, f) != (size_t)sz) { perror("read"); return 2; }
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
        uint32_t vs = u32_le(s + 8);
        uint32_t va = u32_le(s + 12);
        uint32_t rs = u32_le(s + 16);
        uint32_t rp = u32_le(s + 20);
        uint32_t cp = rs < vs ? rs : vs;
        if (rp && cp) memcpy(img + va, pe + rp, cp);
        if (memcmp(s, ".neon\0\0\0", 8) == 0) {
            neon_start = ib + va;
            neon_end = ib + va + vs;
        }
    }
    __builtin___clear_cache((char *)img, (char *)img + map_sz);

    uint32_t t1 = decode_bl_target(0x00029ecc, u32_le((uint8_t *)0x00029ecc));
    uint32_t t2 = decode_bl_target(0x00029f40, u32_le((uint8_t *)0x00029f40));
    if (t1 != neon_start || t2 != neon_start) {
        fprintf(stderr, "BL target mismatch: 0x%08x 0x%08x vs .neon 0x%08x\n", t1, t2, neon_start);
        return 1;
    }
    printf("pe-verify image=0x%08x-0x%08x orig=0x000278c0 neon=0x%08x-0x%08x\n",
           ib, ib + soi, neon_start, neon_end);

    csc_fn fn_orig = (csc_fn)0x000278c0;
    csc_fn fn_neon = (csc_fn)t1;
    const uint32_t *lut = (const uint32_t *)0x00054560;

    if (argc >= 4 && strcmp(argv[2], "bench") == 0) {
        int is_orig = strcmp(argv[3], "orig") == 0;
        int iters = (argc >= 5) ? atoi(argv[4]) : 50;
        int w = 640, h = 384;
        uint8_t *y = malloc(w*h), *u = malloc(w*h/4), *v = malloc(w*h/4);
        uint16_t *dst = malloc(w*h*2);
        fill_rand(y, u, v, w, h);
        for (int i = 0; i < iters; i++) {
            if (is_orig) fn_orig(dst, y, u, v, w, h, w, w/2, w*2, lut, 0);
            else         fn_neon(dst, y, u, v, w, h, w, w/2, w*2, lut, 0);
        }
        return 0;
    }

    int dims[][2] = {{640, 384}, {720, 432}, {648, 384}};
    for (int i = 0; i < 3; i++) {
        int w = dims[i][0], h = dims[i][1];
        uint8_t *y = malloc(w*h + 8), *u = malloc(w*h/4 + 8), *v = malloc(w*h/4 + 8);
        uint8_t *ref = calloc(1, w*h*2 + 8), *neu = calloc(1, w*h*2 + 8);
        fill_rand(y, u, v, w, h);
        fn_orig((uint16_t *)ref, y, u, v, w, h, w, w/2, w*2, lut, 0);
        fn_neon((uint16_t *)neu, y, u, v, w, h, w, w/2, w*2, lut, 0);
        check_err("fast-path", ref, neu, w, h, w*2, 0);

        /* Unaligned Y+1, U+3, V+1, dst+2 */
        memmove(y+1, y, w*h); memmove(u+3, u, w*h/4); memmove(v+1, v, w*h/4);
        memset(ref, 0, w*h*2+8); memset(neu, 0, w*h*2+8);
        fn_orig((uint16_t *)(ref+2), y+1, u+3, v+1, w, h, w, w/2, w*2, lut, 0);
        fn_neon((uint16_t *)(neu+2), y+1, u+3, v+1, w, h, w, w/2, w*2, lut, 0);
        check_err("unaligned Y+1 U+3 V+1 dst+2", ref+2, neu+2, w, h, w*2, 0);

        free(y); free(u); free(v); free(ref); free(neu);
    }

    /* Real fallback trampoline checks (ldr pc -> 0x000278c0) must be bit-exact! */
    {
        int w = 16, h = 4;
        uint8_t *y = malloc(w*h + 8), *u = malloc(w*h/4 + 8), *v = malloc(w*h/4 + 8);
        uint8_t *ref = calloc(1, w*h*4), *neu = calloc(1, w*h*4);
        fill_rand(y, u, v, w, h);

        fn_orig((uint16_t *)ref, y, u, v, 10, 4, 10, 5, 20, lut, 0);
        fn_neon((uint16_t *)neu, y, u, v, 10, 4, 10, 5, 20, lut, 0);
        check_err("real-trampoline w=10", ref, neu, 10, 4, 20, 1);

        memset(ref, 0, w*h*4); memset(neu, 0, w*h*4);
        fn_orig((uint16_t *)ref, y, u, v, 16, 3, 16, 8, 32, lut, 0);
        fn_neon((uint16_t *)neu, y, u, v, 16, 3, 16, 8, 32, lut, 0);
        check_err("real-trampoline h=3", ref, neu, 16, 3, 32, 1);

        memset(ref, 0, w*h*4); memset(neu, 0, w*h*4);
        fn_orig((uint16_t *)ref, y, u, v, 16, 4, 16, 8, 32, lut, 1);
        fn_neon((uint16_t *)neu, y, u, v, 16, 4, 16, 8, 32, lut, 1);
        check_err("real-trampoline mode=1", ref, neu, 16, 4, 32, 1);

        free(y); free(u); free(v); free(ref); free(neu);
    }

    printf("ALL PATCHED-PE VERIFICATIONS PASSED\n");
    return 0;
}
