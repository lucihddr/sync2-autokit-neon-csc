/*
 * s2amcscbench.exe — Standalone read-only WinCE ARM (COREDLL-only) microbenchmark
 * comparing AutoKit.exe scalar 0x000278c0, NEON v1 (akneon-6eb6 exact bytes),
 * and NEON v2 variants (nohints, hints-nopld, hints-pld, L1-row) plus raw
 * memset/memcpy/NEON-write bandwidth on CreateDIBSection vs malloc() heap RAM.
 *
 * Does NOT touch AutoKit.exe or the registry.
 *
 * Command line:
 *   s2amcscbench.exe <cfg_file>   (line 1 = full path of output cscbench.txt)
 *   s2amcscbench.exe <out.txt>    (direct output path)
 */
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cscbench_blobs.h"

#define BENCH_W        640
#define BENCH_H        384
#define BENCH_YS       640
#define BENCH_UVS      320
#define BENCH_DS       (BENCH_W * 2)
#define FRAME_BYTES    (BENCH_DS * BENCH_H)   /* 491,520 B */
#define TOTAL_FRAMES   200
#define BATCHES        20
#define BATCH_FRAMES   (TOTAL_FRAMES / BATCHES) /* 10 */
#define WARMUP_FRAMES  5

typedef void (*csc_fn)(uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                       int w, int h, int ys, int uvs, int ds, const uint32_t *lut, int mode);

/* Output buffer writer (pure COREDLL, zero CRT sprintf float deps) */
static char g_log[16384];
static DWORD g_log_len = 0;
static volatile uint32_t g_sink = 0;

static void log_str(const char *s)
{
    while (*s && g_log_len < sizeof(g_log) - 1)
        g_log[g_log_len++] = *s++;
}

static void log_char(char c)
{
    if (g_log_len < sizeof(g_log) - 1)
        g_log[g_log_len++] = c;
}

static void log_u32(uint32_t v)
{
    char buf[16];
    int n = 0;
    if (v == 0) { log_char('0'); return; }
    while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n--) log_char(buf[n]);
}

static void log_hex32(uint32_t v)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    log_str("0x");
    for (i = 28; i >= 0; i -= 4)
        log_char(hx[(v >> i) & 15]);
}

/* Format fixed-point hundredths (e.g. 1234 -> "12.34") */
static void log_fp2(uint64_t val_x100)
{
    uint32_t whole = (uint32_t)(val_x100 / 100);
    uint32_t frac  = (uint32_t)(val_x100 % 100);
    log_u32(whole);
    log_char('.');
    log_char((char)('0' + (frac / 10)));
    log_char((char)('0' + (frac % 10)));
}

static void log_pad_str(const char *s, int width)
{
    int len = 0;
    const char *p = s;
    while (*p++) len++;
    log_str(s);
    while (len++ < width) log_char(' ');
}

static void log_nl(void)
{
    log_str("\r\n");
}

static uint32_t fnv1a_32(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t sample_frame_csum(const uint8_t *dst, size_t bytes)
{
    uint32_t h = 0x811c9dc5u;
    size_t step = bytes / 16;
    size_t i;
    for (i = 0; i < bytes; i += step) {
        uint32_t w = *(const uint32_t *)(dst + i);
        h ^= w;
        h *= 16777619u;
    }
    return h;
}

/* Timer abstraction (QPC with GetTickCount fallback) */
static int g_use_qpc = 0;
static LARGE_INTEGER g_qpc_freq;

static void timer_init(void)
{
    g_qpc_freq.QuadPart = 0;
    if (QueryPerformanceFrequency(&g_qpc_freq) && g_qpc_freq.QuadPart > 0)
        g_use_qpc = 1;
}

static uint64_t timer_now_ticks(void)
{
    if (g_use_qpc) {
        LARGE_INTEGER c;
        QueryPerformanceCounter(&c);
        return (uint64_t)c.QuadPart;
    }
    return (uint64_t)GetTickCount();
}

static uint64_t ticks_to_us(uint64_t dt)
{
    if (g_use_qpc) {
        uint64_t f = (uint64_t)g_qpc_freq.QuadPart;
        uint64_t sec = dt / f;
        uint64_t rem = dt % f;
        return sec * 1000000ULL + (rem * 1000000ULL) / f;
    }
    return dt * 1000ULL;
}

static void sort_u64(uint64_t *a, int n)
{
    int i, j;
    for (i = 1; i < n; i++) {
        uint64_t k = a[i];
        j = i - 1;
        while (j >= 0 && a[j] > k) { a[j + 1] = a[j]; j--; }
        a[j + 1] = k;
    }
}

typedef struct {
    uint64_t total_us;
    uint64_t avg_us_frame;
    uint64_t min_us_frame;
    uint64_t med_us_frame;
    uint64_t max_us_frame;
    uint32_t full_csum;
    uint32_t run_csum;
} BenchResult;

static void run_csc_bench(BenchResult *res, csc_fn fn,
                          uint16_t *dst, const uint8_t *y, const uint8_t *u, const uint8_t *v,
                          int ds, const uint32_t *lut, size_t csum_bytes)
{
    uint64_t batch_us[BATCHES];
    uint64_t total = 0;
    uint32_t run_csum = 0;
    int i, b;

    /* 1-frame full checksum */
    memset(dst, 0xA5, csum_bytes);
    fn(dst, y, u, v, BENCH_W, BENCH_H, BENCH_YS, BENCH_UVS, ds, lut, 0);
    res->full_csum = fnv1a_32(dst, csum_bytes);

    /* Warmup */
    for (i = 0; i < WARMUP_FRAMES; i++) {
        fn(dst, y, u, v, BENCH_W, BENCH_H, BENCH_YS, BENCH_UVS, ds, lut, 0);
        run_csum ^= sample_frame_csum((const uint8_t *)dst, csum_bytes);
    }

    /* Measured: 20 batches x 10 frames = 200 frames */
    for (b = 0; b < BATCHES; b++) {
        uint64_t t0 = timer_now_ticks();
        for (i = 0; i < BATCH_FRAMES; i++) {
            fn(dst, y, u, v, BENCH_W, BENCH_H, BENCH_YS, BENCH_UVS, ds, lut, 0);
            run_csum ^= sample_frame_csum((const uint8_t *)dst, csum_bytes);
        }
        uint64_t dt = ticks_to_us(timer_now_ticks() - t0);
        batch_us[b] = dt / BATCH_FRAMES;
        total += dt;
    }
    g_sink ^= run_csum;
    sort_u64(batch_us, BATCHES);

    res->total_us = total;
    res->avg_us_frame = total / TOTAL_FRAMES;
    res->min_us_frame = batch_us[0];
    res->med_us_frame = (batch_us[BATCHES / 2 - 1] + batch_us[BATCHES / 2]) / 2;
    res->max_us_frame = batch_us[BATCHES - 1];
    res->run_csum = run_csum;
}

/* NEON 32-byte write-only sweep (491,520 = 15,360 * 32) to prove raw store BW ceiling.
 * Guards :128 hint at runtime so SCTLR.A=1 cannot fault even on unaligned DIB. */
static void neon_write_sweep(uint8_t *dst, uint32_t bytes)
{
    uint32_t blocks = bytes >> 5; /* / 32 */
    if (((uintptr_t)dst & 15u) == 0) {
        __asm__ volatile(
            ".fpu neon\n\t"
            "vmov.u8 q0, #0x55\n\t"
            "vmov.u8 q1, #0xaa\n\t"
            "1:\n\t"
            "vst1.8 {d0, d1}, [%0, :128]!\n\t"
            "vst1.8 {d2, d3}, [%0, :128]!\n\t"
            "subs %1, %1, #1\n\t"
            "bne 1b\n\t"
            : "+r"(dst), "+r"(blocks)
            :
            : "q0", "q1", "cc", "memory");
    } else {
        __asm__ volatile(
            ".fpu neon\n\t"
            "vmov.u8 q0, #0x55\n\t"
            "vmov.u8 q1, #0xaa\n\t"
            "1:\n\t"
            "vst1.8 {d0, d1}, [%0]!\n\t"
            "vst1.8 {d2, d3}, [%0]!\n\t"
            "subs %1, %1, #1\n\t"
            "bne 1b\n\t"
            : "+r"(dst), "+r"(blocks)
            :
            : "q0", "q1", "cc", "memory");
    }
}

static void run_mem_bench(BenchResult *res, int kind, uint8_t *dst, const uint8_t *src, uint32_t bytes)
{
    uint64_t batch_us[BATCHES];
    uint64_t total = 0;
    uint32_t run_csum = 0;
    int i, b;

    for (i = 0; i < WARMUP_FRAMES; i++) {
        if (kind == 0) memset(dst, 0x55, bytes);
        else if (kind == 1) memcpy(dst, src, bytes);
        else neon_write_sweep(dst, bytes);
        run_csum ^= sample_frame_csum(dst, bytes);
    }

    for (b = 0; b < BATCHES; b++) {
        uint64_t t0 = timer_now_ticks();
        for (i = 0; i < BATCH_FRAMES; i++) {
            if (kind == 0) memset(dst, (b + i) & 0xff, bytes);
            else if (kind == 1) memcpy(dst, src, bytes);
            else neon_write_sweep(dst, bytes);
            run_csum ^= *(const uint32_t *)(dst + ((i * 4096) & 0x3ffff));
        }
        uint64_t dt = ticks_to_us(timer_now_ticks() - t0);
        batch_us[b] = dt / BATCH_FRAMES;
        total += dt;
    }
    g_sink ^= run_csum;
    sort_u64(batch_us, BATCHES);

    res->total_us = total;
    res->avg_us_frame = total / TOTAL_FRAMES;
    res->min_us_frame = batch_us[0];
    res->med_us_frame = (batch_us[BATCHES / 2 - 1] + batch_us[BATCHES / 2]) / 2;
    res->max_us_frame = batch_us[BATCHES - 1];
    res->full_csum = fnv1a_32(dst, bytes);
    res->run_csum = run_csum;
}

static void log_result_row(const char *label, const BenchResult *r, uint64_t orig_us, uint64_t v1_us, int show_mbs)
{
    log_pad_str(label, 27);
    log_str("avg=");
    log_fp2(r->avg_us_frame / 10);
    log_str("ms med=");
    log_fp2(r->med_us_frame / 10);
    log_str(" min=");
    log_fp2(r->min_us_frame / 10);
    log_str(" max=");
    log_fp2(r->max_us_frame / 10);
    if (r->avg_us_frame > 0) {
        log_str(" fps=");
        log_fp2(100000000ULL / r->avg_us_frame);
    }
    if (show_mbs && r->avg_us_frame > 0) {
        /* MB/s = (491520 / 1048576) / (avg_us / 1e6) = 468750 / avg_us (x100 -> 46875000) */
        uint64_t mbs_x100 = (uint64_t)FRAME_BYTES * 100000000ULL / (1048576ULL * r->avg_us_frame);
        log_str(" BW=");
        log_fp2(mbs_x100);
        log_str("MB/s");
    } else if (orig_us > 0 && r->avg_us_frame > 0) {
        log_str(" vsOrig=");
        log_fp2(orig_us * 100ULL / r->avg_us_frame);
        log_str("x");
        if (v1_us > 0) {
            log_str(" vsV1=");
            log_fp2(v1_us * 100ULL / r->avg_us_frame);
            log_str("x");
        }
    }
    log_str(" csum=");
    log_hex32(r->full_csum);
    log_nl();
}

static void fill_pattern(uint8_t *y, uint8_t *u, uint8_t *v)
{
    int r, c;
    for (r = 0; r < BENCH_H; r++) {
        for (c = 0; c < BENCH_W; c++) {
            uint32_t val = 16u + (uint32_t)(((c * 190u) / (BENCH_W - 1)) + ((r * 29u) / (BENCH_H - 1)));
            val ^= (uint32_t)(((c >> 2) ^ (r >> 2)) & 7u);
            y[r * BENCH_YS + c] = (uint8_t)(val > 235u ? 235u : val);
        }
    }
    for (r = 0; r < BENCH_H / 2; r++) {
        for (c = 0; c < BENCH_W / 2; c++) {
            u[r * BENCH_UVS + c] = (uint8_t)(16u + (r * 224u) / (BENCH_H / 2 - 1));
            v[r * BENCH_UVS + c] = (uint8_t)(240u - (c * 224u) / (BENCH_W / 2 - 1));
        }
    }
}

static void *align16(void *p)
{
    uintptr_t a = (uintptr_t)p;
    return (void *)((a + 15u) & ~(uintptr_t)15u);
}

static void patch_u32(uint8_t *buf, uint32_t off, uint32_t val)
{
    memcpy(buf + off, &val, 4);
}

static int parse_out_path(const wchar_t *cmdline, wchar_t *out, size_t max_chars)
{
    size_t len = 0;
    wchar_t path[MAX_PATH];
    size_t i = 0;

    while (*cmdline == L' ' || *cmdline == L'\t') cmdline++;
    if (*cmdline == L'"') {
        cmdline++;
        while (*cmdline && *cmdline != L'"' && i < MAX_PATH - 1) path[i++] = *cmdline++;
    } else {
        while (*cmdline && i < MAX_PATH - 1) path[i++] = *cmdline++;
        while (i > 0 && (path[i - 1] == L' ' || path[i - 1] == L'\t')) i--;
    }
    path[i] = 0;
    if (i == 0) return 0;

    /* If .txt passed directly, use it; otherwise read first line from cfg file */
    if (i >= 4 && path[i - 4] == L'.' &&
        (path[i - 3] == L't' || path[i - 3] == L'T') &&
        (path[i - 2] == L'x' || path[i - 2] == L'X') &&
        (path[i - 1] == L't' || path[i - 1] == L'T')) {
        while (len < i && len < max_chars - 1) { out[len] = path[len]; len++; }
        out[len] = 0;
        return 1;
    }

    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    char raw[512];
    DWORD got = 0;
    BOOL ok = ReadFile(hf, raw, sizeof(raw) - 1, &got, NULL);
    CloseHandle(hf);
    if (!ok || got == 0) return 0;
    raw[got] = 0;

    /* Strip UTF-8 BOM if present, take line 1 */
    DWORD start = 0;
    if (got >= 3 && (unsigned char)raw[0] == 0xef && (unsigned char)raw[1] == 0xbb && (unsigned char)raw[2] == 0xbf)
        start = 3;
    while (start < got && len < max_chars - 1 && raw[start] != '\r' && raw[start] != '\n') {
        out[len++] = (wchar_t)(unsigned char)raw[start++];
    }
    out[len] = 0;
    return len > 0;
}

static void write_file_all(const wchar_t *path, const char *data, DWORD len)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(hf, data, len, &written, NULL);
    CloseHandle(hf);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmdLine, int nShow)
{
    (void)hInst; (void)hPrev; (void)nShow;
    wchar_t out_path[MAX_PATH];
    if (!parse_out_path(lpCmdLine ? lpCmdLine : L"", out_path, MAX_PATH))
        return 2;

    timer_init();

    log_str("s2amcscbench: 640x384 I420->RGB565 microbenchmark (read-only; AutoKit.exe untouched)"); log_nl();
    log_str("frames="); log_u32(TOTAL_FRAMES);
    log_str(" batches="); log_u32(BATCHES);
    log_str("x"); log_u32(BATCH_FRAMES);
    log_str(" warmup="); log_u32(WARMUP_FRAMES);
    log_str(" timer="); log_str(g_use_qpc ? "QPC" : "GetTickCount");
    if (g_use_qpc) {
        log_str(" qpc_freq="); log_u32((uint32_t)g_qpc_freq.QuadPart);
    }
    log_nl();
    log_str("v1_sha256="); log_str(V1_SHA256); log_nl();

    /* Allocate RWX executable block for exact machine-code blobs */
    uint8_t *exec = (uint8_t *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!exec) {
        log_str("ERROR: VirtualAlloc(RWX) failed err="); log_u32(GetLastError()); log_nl();
        write_file_all(out_path, g_log, g_log_len);
        return 3;
    }

    uint8_t *lut_raw = (uint8_t *)malloc(sizeof(g_lut_data) + 32);
    uint8_t *y_raw   = (uint8_t *)malloc(BENCH_YS * BENCH_H + 64);
    uint8_t *u_raw   = (uint8_t *)malloc(BENCH_UVS * (BENCH_H / 2) + 64);
    uint8_t *v_raw   = (uint8_t *)malloc(BENCH_UVS * (BENCH_H / 2) + 64);
    uint8_t *ram_raw = (uint8_t *)malloc(FRAME_BYTES + 64);
    uint8_t *src_raw = (uint8_t *)malloc(FRAME_BYTES + 64);
    uint8_t *l1_raw  = (uint8_t *)malloc(BENCH_DS + 64);
    if (!lut_raw || !y_raw || !u_raw || !v_raw || !ram_raw || !src_raw || !l1_raw) {
        log_str("ERROR: malloc failed"); log_nl();
        write_file_all(out_path, g_log, g_log_len);
        return 4;
    }

    uint32_t *lut = (uint32_t *)align16(lut_raw);
    uint8_t *y = (uint8_t *)align16(y_raw);
    uint8_t *u = (uint8_t *)align16(u_raw);
    uint8_t *v = (uint8_t *)align16(v_raw);
    uint8_t *dst_ram = (uint8_t *)align16(ram_raw);
    uint8_t *src_ram = (uint8_t *)align16(src_raw);
    uint8_t *l1_row  = (uint8_t *)align16(l1_raw);

    memcpy(lut, g_lut_data, sizeof(g_lut_data));
    fill_pattern(y, u, v);
    memset(src_ram, 0x3c, FRAME_BYTES);

    /* Place orig + v1 + v2 blobs inside RWX page (16-byte aligned slots) */
    uint32_t off = 0;
    uint8_t *p_orig_base = exec + off; off = (off + sizeof(g_orig_code) + 15u) & ~15u;
    uint8_t *p_v1        = exec + off; off = (off + sizeof(g_v1_code) + 15u) & ~15u;
    uint8_t *p_v2_nh     = exec + off; off = (off + sizeof(g_v2_nh_code) + 15u) & ~15u;
    uint8_t *p_v2_hn     = exec + off; off = (off + sizeof(g_v2_hn_code) + 15u) & ~15u;
    uint8_t *p_v2_hp     = exec + off; off = (off + sizeof(g_v2_hp_code) + 15u) & ~15u;
    uint8_t *p_v2_l1     = exec + off; off = (off + sizeof(g_v2_l1_code) + 15u) & ~15u;

    uint32_t orig_entry = (uint32_t)(p_orig_base + ORIG_ENTRY_OFFSET);
    uint32_t lut_addr   = (uint32_t)lut;

    memcpy(p_orig_base, g_orig_code, sizeof(g_orig_code));
    memcpy(p_v1,    g_v1_code,    sizeof(g_v1_code));
    memcpy(p_v2_nh, g_v2_nh_code, sizeof(g_v2_nh_code));
    memcpy(p_v2_hn, g_v2_hn_code, sizeof(g_v2_hn_code));
    memcpy(p_v2_hp, g_v2_hp_code, sizeof(g_v2_hp_code));
    memcpy(p_v2_l1, g_v2_l1_code, sizeof(g_v2_l1_code));

    /* Patch ONLY the 4-byte literal pool words (instruction bytes stay 100% identical!) */
    patch_u32(p_v1,    V1_FB_OFF,    orig_entry); patch_u32(p_v1,    V1_LUT_OFF,    lut_addr);
    patch_u32(p_v2_nh, V2_NH_FB_OFF, orig_entry); patch_u32(p_v2_nh, V2_NH_LUT_OFF, lut_addr);
    patch_u32(p_v2_hn, V2_HN_FB_OFF, orig_entry); patch_u32(p_v2_hn, V2_HN_LUT_OFF, lut_addr);
    patch_u32(p_v2_hp, V2_HP_FB_OFF, orig_entry); patch_u32(p_v2_hp, V2_HP_LUT_OFF, lut_addr);
    patch_u32(p_v2_l1, V2_L1_FB_OFF, orig_entry); patch_u32(p_v2_l1, V2_L1_LUT_OFF, lut_addr);

    FlushInstructionCache(GetCurrentProcess(), exec, 16384);

    csc_fn fn_orig  = (csc_fn)orig_entry;
    csc_fn fn_v1    = (csc_fn)p_v1;
    csc_fn fn_v2_nh = (csc_fn)p_v2_nh;
    csc_fn fn_v2_hn = (csc_fn)p_v2_hn;
    csc_fn fn_v2_hp = (csc_fn)p_v2_hp;
    csc_fn fn_v2_l1 = (csc_fn)p_v2_l1;

    /* Create top-down 640x384 16-bit RGB565 CreateDIBSection (matches AutoKit.exe) */
    struct {
        BITMAPINFOHEADER bmiHeader;
        DWORD masks[3];
    } bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth       = BENCH_W;
    bmi.bmiHeader.biHeight      = -BENCH_H; /* top-down */
    bmi.bmiHeader.biPlanes      = 1;
    bmi.bmiHeader.biBitCount    = 16;
    bmi.bmiHeader.biCompression = BI_BITFIELDS;
    bmi.masks[0] = 0x0000F800u;
    bmi.masks[1] = 0x000007E0u;
    bmi.masks[2] = 0x0000001Fu;

    void *dib_bits = NULL;
    HDC hdc = GetDC(NULL);
    HBITMAP hbmp = CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    const char *dib_mode = "BI_BITFIELDS_RGB565";
    if (!hbmp || !dib_bits) {
        bmi.bmiHeader.biCompression = BI_RGB;
        bmi.masks[0] = bmi.masks[1] = bmi.masks[2] = 0;
        hbmp = CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
        dib_mode = "BI_RGB_16";
    }
    if (hdc) ReleaseDC(NULL, hdc);
    if (!hbmp || !dib_bits) {
        log_str("ERROR: CreateDIBSection failed err="); log_u32(GetLastError()); log_nl();
        write_file_all(out_path, g_log, g_log_len);
        return 5;
    }

    uint8_t *dst_dib = (uint8_t *)dib_bits;
    log_str("dib_mode="); log_str(dib_mode);
    log_str(" dib_ptr="); log_hex32((uint32_t)dst_dib);
    log_str(" dib&15="); log_u32((uint32_t)dst_dib & 15u);
    log_str(" ram_ptr="); log_hex32((uint32_t)dst_ram);
    log_str(" ram&15="); log_u32((uint32_t)dst_ram & 15u);
    log_nl();
    log_str("y&15="); log_u32((uint32_t)y & 15u);
    log_str(" u&7="); log_u32((uint32_t)u & 7u);
    log_str(" v&7="); log_u32((uint32_t)v & 7u);
    log_str(" l1&15="); log_u32((uint32_t)l1_row & 15u);
    log_str(" hinted_active=");
    log_str((((uint32_t)dst_dib | (uint32_t)y | BENCH_YS | BENCH_DS) & 15u) == 0 &&
            (((uint32_t)u | (uint32_t)v | BENCH_UVS) & 7u) == 0 ? "YES" : "NO");
    log_nl();
    log_nl();

    BenchResult r_a, r_b, r_c, r_d, r_e, r_f, r_g;
    BenchResult r_ms_dib, r_ms_ram, r_mc_dib, r_mc_ram, r_nw_dib, r_nw_ram;

    run_csc_bench(&r_a, fn_orig,  (uint16_t *)dst_dib, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_b, fn_v1,    (uint16_t *)dst_dib, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_c, fn_v2_nh, (uint16_t *)dst_dib, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_d, fn_v2_hn, (uint16_t *)dst_dib, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_e, fn_v2_hp, (uint16_t *)dst_dib, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_f, fn_v2_hn, (uint16_t *)dst_ram, y, u, v, BENCH_DS, lut, FRAME_BYTES);
    run_csc_bench(&r_g, fn_v2_l1, (uint16_t *)l1_row,  y, u, v, 0,        lut, BENCH_DS);

    run_mem_bench(&r_ms_dib, 0, dst_dib, src_ram, FRAME_BYTES);
    run_mem_bench(&r_ms_ram, 0, dst_ram, src_ram, FRAME_BYTES);
    run_mem_bench(&r_mc_dib, 1, dst_dib, src_ram, FRAME_BYTES);
    run_mem_bench(&r_mc_ram, 1, dst_ram, src_ram, FRAME_BYTES);
    run_mem_bench(&r_nw_dib, 2, dst_dib, src_ram, FRAME_BYTES);
    run_mem_bench(&r_nw_ram, 2, dst_ram, src_ram, FRAME_BYTES);

    log_str("--- CSC Benchmarks (640x384, 200 frames, ms/frame) ---"); log_nl();
    log_result_row("(a) orig scalar -> DIB",     &r_a, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(b) v1 .neon -> DIB",        &r_b, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(c) v2-nohints -> DIB",      &r_c, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(d) v2-hints-nopld -> DIB",  &r_d, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(e) v2-hints-pld -> DIB",    &r_e, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(f) v2-hints-nopld -> RAM",  &r_f, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_result_row("(g) v2-l1row (1280 B)",      &r_g, r_a.avg_us_frame, r_b.avg_us_frame, 0);
    log_nl();

    log_str("bitexact_check: ");
    if (r_b.full_csum == r_c.full_csum &&
        r_b.full_csum == r_d.full_csum &&
        r_b.full_csum == r_e.full_csum &&
        r_b.full_csum == r_f.full_csum) {
        log_str("PASS (v1 == v2-nohints == v2-hints-nopld == v2-hints-pld == v2-RAM)");
    } else {
        log_str("FAIL (checksum mismatch!)");
    }
    log_nl();
    log_nl();

    log_str("--- (h) Raw Memory Bandwidth (491,520 B x 200) ---"); log_nl();
    log_result_row("memset -> DIB",              &r_ms_dib, 0, 0, 1);
    log_result_row("memset -> malloc RAM",       &r_ms_ram, 0, 0, 1);
    log_result_row("memcpy -> DIB",              &r_mc_dib, 0, 0, 1);
    log_result_row("memcpy -> malloc RAM",       &r_mc_ram, 0, 0, 1);
    log_result_row("neon-vst1 -> DIB",           &r_nw_dib, 0, 0, 1);
    log_result_row("neon-vst1 -> malloc RAM",    &r_nw_ram, 0, 0, 1);
    log_nl();
    log_str("sink="); log_hex32(g_sink); log_nl();

    write_file_all(out_path, g_log, g_log_len);

    DeleteObject(hbmp);
    free(l1_raw); free(src_raw); free(ram_raw);
    free(v_raw); free(u_raw); free(y_raw); free(lut_raw);
    VirtualFree(exec, 0, MEM_RELEASE);
    return 0;
}
