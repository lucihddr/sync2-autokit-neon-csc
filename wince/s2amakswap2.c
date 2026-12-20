/*
 * s2amakswap2.exe — WinCE ARM (COREDLL-only) safe v1->v2 / orig->v2 AutoKit.exe
 * upgrade and verified rollback helper with on-car FIPS 180-4 SHA-256 checks.
 *
 * Known hashes:
 *   ORIG: 369664 B  2b1f16062e3be97bbe8deacc1eb493ab9207dbaba5c1dd3f043125884d6f9052
 *   V1:   370688 B  3bb6c3ac1583b5b6699038ca499557d565c38775c65e46027b182f18f3b3716e
 *   V2:   371712 B  68d74d592c8b4a456b4a4dd6dfc6d8584715627a76340fb9e6cd30a9023e1f6d
 *
 * Config file lines (UTF-8/ASCII, newline-separated — avoids MortScript quoting bugs):
 *   install / <new_v2_src> / <live_dst> / <orig_backup_path> / <report_dir>
 *   restore / <orig_src>   / <live_dst> / <orig_backup_path> / <report_dir>
 *
 * Guarantees:
 *   - NEVER overwrites an existing backup file.
 *   - NEVER backs up V1 as stock orig.
 *   - On install from V1, requires existing backup to match stock ORIG SHA-256.
 *   - On install from ORIG, verifies existing backup == ORIG or creates & verifies it.
 *   - On post-copy verification failure, rolls back automatically to verified ORIG.
 *   - Uses distinct markers: akneon2-result.txt, akneon2-applied.txt, akneon2-restored.txt.
 */
#include <windows.h>

#define ORIG_SIZE   369664UL
#define ORIG_SHA256 "2b1f16062e3be97bbe8deacc1eb493ab9207dbaba5c1dd3f043125884d6f9052"
#define V1_SIZE     370688UL
#define V1_SHA256   "3bb6c3ac1583b5b6699038ca499557d565c38775c65e46027b182f18f3b3716e"
#define V2_SIZE     371712UL
#define V2_SHA256   "68d74d592c8b4a456b4a4dd6dfc6d8584715627a76340fb9e6cd30a9023e1f6d"

/* ---- SHA-256 (FIPS 180-4) ---- */
typedef struct {
    DWORD state[8], bytes_low, bytes_high, fill;
    BYTE block[64];
} Sha256;

static const DWORD sha_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(Sha256 *sha, const BYTE *p)
{
    DWORD w[64], v[8], t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((DWORD)p[4 * i] << 24) | ((DWORD)p[4 * i + 1] << 16) |
               ((DWORD)p[4 * i + 2] << 8) | (DWORD)p[4 * i + 3];
    for (i = 16; i < 64; i++)
        w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
               (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
    for (i = 0; i < 8; i++) v[i] = sha->state[i];
    for (i = 0; i < 64; i++) {
        t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) +
             sha_k[i] + w[i];
        t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1;
        v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) sha->state[i] += v[i];
}

static void sha256_init(Sha256 *sha)
{
    static const DWORD start[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    int i;
    for (i = 0; i < 8; i++) sha->state[i] = start[i];
    sha->bytes_low = sha->bytes_high = sha->fill = 0;
}

static void sha256_update(Sha256 *sha, const BYTE *data, DWORD length)
{
    DWORD before = sha->bytes_low;
    sha->bytes_low += length;
    if (sha->bytes_low < before) sha->bytes_high++;
    if (sha->fill) {
        while (length && sha->fill < 64) { sha->block[sha->fill++] = *data++; length--; }
        if (sha->fill < 64) return;
        sha256_block(sha, sha->block);
        sha->fill = 0;
    }
    while (length >= 64) { sha256_block(sha, data); data += 64; length -= 64; }
    while (length--) sha->block[sha->fill++] = *data++;
}

static void sha256_hex(Sha256 *sha, char out[65])
{
    static const char hx[] = "0123456789abcdef";
    DWORD high = (sha->bytes_high << 3) | (sha->bytes_low >> 29), low = sha->bytes_low << 3;
    BYTE digest[32];
    int i;
    sha->block[sha->fill++] = 0x80;
    if (sha->fill > 56) {
        while (sha->fill < 64) sha->block[sha->fill++] = 0;
        sha256_block(sha, sha->block);
        sha->fill = 0;
    }
    while (sha->fill < 56) sha->block[sha->fill++] = 0;
    for (i = 0; i < 4; i++) {
        sha->block[56 + i] = (BYTE)(high >> (24 - 8 * i));
        sha->block[60 + i] = (BYTE)(low >> (24 - 8 * i));
    }
    sha256_block(sha, sha->block);
    for (i = 0; i < 32; i++) {
        DWORD v = sha->state[i / 4];
        digest[i] = (BYTE)(v >> (24 - 8 * (i % 4)));
    }
    for (i = 0; i < 32; i++) {
        out[2 * i] = hx[digest[i] >> 4];
        out[2 * i + 1] = hx[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

static int str_eq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int wstr_eq(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void w_join(WCHAR *out, DWORD cap, const WCHAR *dir, const WCHAR *name)
{
    DWORD i = 0, j = 0;
    while (dir[i] && i + 1 < cap) { out[i] = dir[i]; i++; }
    if (i > 0 && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (name[j] && i + 1 < cap) { out[i++] = name[j++]; }
    out[i] = L'\0';
}

static void append_str(char *buf, DWORD cap, DWORD *pos, const char *s)
{
    while (*s && *pos + 1 < cap) buf[(*pos)++] = *s++;
    buf[*pos] = '\0';
}

static void append_uint(char *buf, DWORD cap, DWORD *pos, DWORD v)
{
    char tmp[16];
    int n = 0;
    if (v == 0) { append_str(buf, cap, pos, "0"); return; }
    while (v && n < 15) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0 && *pos + 1 < cap) buf[(*pos)++] = tmp[--n];
    buf[*pos] = '\0';
}

static BOOL write_text(const WCHAR *path, const char *text)
{
    DWORD len = 0, wrote = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    while (text[len]) len++;
    WriteFile(h, text, len, &wrote, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
    return wrote == len;
}

static BOOL hash_file(const WCHAR *path, DWORD *out_size, char out_hex[65])
{
    static BYTE chunk[8192];
    Sha256 sha;
    DWORD got = 0, total = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        *out_size = 0;
        out_hex[0] = '\0';
        return FALSE;
    }
    sha256_init(&sha);
    for (;;) {
        if (!ReadFile(h, chunk, sizeof(chunk), &got, NULL)) {
            CloseHandle(h);
            *out_size = total;
            out_hex[0] = '\0';
            return FALSE;
        }
        if (!got) break;
        sha256_update(&sha, chunk, got);
        total += got;
    }
    CloseHandle(h);
    *out_size = total;
    sha256_hex(&sha, out_hex);
    return TRUE;
}

static BOOL copy_file_flush(const WCHAR *src, const WCHAR *dst, DWORD *out_err)
{
    static BYTE chunk[8192];
    HANDLE hs, hd;
    DWORD got = 0, wrote = 0;
    hs = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs == INVALID_HANDLE_VALUE) { *out_err = GetLastError(); return FALSE; }
    hd = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) { *out_err = GetLastError(); CloseHandle(hs); return FALSE; }
    for (;;) {
        if (!ReadFile(hs, chunk, sizeof(chunk), &got, NULL)) {
            *out_err = GetLastError(); CloseHandle(hd); CloseHandle(hs); return FALSE;
        }
        if (!got) break;
        if (!WriteFile(hd, chunk, got, &wrote, NULL) || wrote != got) {
            *out_err = GetLastError(); CloseHandle(hd); CloseHandle(hs); return FALSE;
        }
    }
    FlushFileBuffers(hd);
    CloseHandle(hd);
    CloseHandle(hs);
    *out_err = 0;
    return TRUE;
}

static BOOL file_exists(const WCHAR *path)
{
    return GetFileAttributesW(path) != 0xFFFFFFFFUL;
}

static int read_cfg_lines(const WCHAR *cfg_path, WCHAR lines[6][MAX_PATH])
{
    static char raw[4096];
    DWORD got = 0, i = 0;
    int count = 0;
    HANDLE h = CreateFileW(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, raw, sizeof(raw) - 1, &got, NULL)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    raw[got] = '\0';
    while (i < got && count < 6) {
        int n = 0;
        while (i < got && (raw[i] == '\r' || raw[i] == '\n')) i++;
        if (i >= got) break;
        while (i < got && raw[i] != '\r' && raw[i] != '\n' && n + 1 < MAX_PATH)
            lines[count][n++] = (WCHAR)(BYTE)raw[i++];
        lines[count][n] = L'\0';
        count++;
    }
    return count;
}

static void log_file_info(char *log, DWORD cap, DWORD *pos, const char *tag, DWORD sz, const char *hex)
{
    append_str(log, cap, pos, tag);
    append_str(log, cap, pos, "|size=");
    append_uint(log, cap, pos, sz);
    append_str(log, cap, pos, "|sha256=");
    append_str(log, cap, pos, hex);
    append_str(log, cap, pos, "\r\n");
}

static void write_stop(const WCHAR *report_dir, const WCHAR *stop_name, const char *msg,
                       const char *log)
{
    WCHAR p[MAX_PATH];
    w_join(p, MAX_PATH, report_dir, L"akneon2-result.txt");
    write_text(p, log);
    w_join(p, MAX_PATH, report_dir, stop_name);
    write_text(p, msg);
}

static int is_orig(DWORD sz, const char *hex) { return sz == ORIG_SIZE && str_eq(hex, ORIG_SHA256); }
static int is_v1(DWORD sz, const char *hex)   { return sz == V1_SIZE && str_eq(hex, V1_SHA256); }
static int is_v2(DWORD sz, const char *hex)   { return sz == V2_SIZE && str_eq(hex, V2_SHA256); }

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    static WCHAR args[6][MAX_PATH];
    static WCHAR cfg_path[MAX_PATH];
    static char log[4096];
    DWORD pos = 0, sz = 0, err = 0;
    char hex[65];
    WCHAR rep[MAX_PATH];
    int argc = 0;
    (void)inst; (void)prev; (void)show;
    log[0] = '\0';

    {
        LPWSTR p = cmd;
        int n = 0;
        while (*p == L' ' || *p == L'\t') p++;
        if (*p == L'"') p++;
        while (*p && *p != L'"' && *p != L'\r' && *p != L'\n' && n + 1 < MAX_PATH)
            cfg_path[n++] = *p++;
        while (n > 0 && (cfg_path[n - 1] == L' ' || cfg_path[n - 1] == L'\t')) n--;
        cfg_path[n] = L'\0';
    }
    if (!cfg_path[0]) return 1;
    argc = read_cfg_lines(cfg_path, args);
    if (argc < 5) return 2;

    if (wstr_eq(args[0], L"install")) {
        const WCHAR *src = args[1], *dst = args[2], *bak = args[3], *rdir = args[4];
        int live_was_orig = 0, live_was_v1 = 0;
        append_str(log, sizeof(log), &pos, "mode|install-v2\r\n");

        /* 1. Verify v2 payload source */
        if (!hash_file(src, &sz, hex) || !is_v2(sz, hex)) {
            log_file_info(log, sizeof(log), &pos, "payload", sz, hex);
            write_stop(rdir, L"payload-bad.txt", "v2 AutoKit.exe payload size/sha256 mismatch; nothing changed\r\n", log);
            return 10;
        }
        log_file_info(log, sizeof(log), &pos, "payload", sz, hex);

        /* 2. Inspect live AutoKit.exe — allow ONLY ORIG or V1 */
        if (!hash_file(dst, &sz, hex)) {
            log_file_info(log, sizeof(log), &pos, "live-before", sz, hex);
            write_stop(rdir, L"stale.txt", "live AutoKit.exe missing or unreadable; nothing changed\r\n", log);
            return 11;
        }
        log_file_info(log, sizeof(log), &pos, "live-before", sz, hex);
        if (is_v2(sz, hex)) {
            append_str(log, sizeof(log), &pos, "status|already-v2\r\n");
            write_stop(rdir, L"already-v2.txt", "v2 AutoKit.exe is already installed; nothing changed\r\n", log);
            return 12;
        }
        live_was_orig = is_orig(sz, hex);
        live_was_v1   = is_v1(sz, hex);
        if (!live_was_orig && !live_was_v1) {
            write_stop(rdir, L"stale.txt", "live AutoKit.exe does not match ORIG or V1 sha256; nothing changed\r\n", log);
            return 11;
        }

        /* 3. Verify/ensure stock ORIG backup — NEVER overwrite backup, NEVER back up V1! */
        if (file_exists(bak)) {
            if (!hash_file(bak, &sz, hex) || !is_orig(sz, hex)) {
                log_file_info(log, sizeof(log), &pos, "backup-bad", sz, hex);
                write_stop(rdir, L"backup-bad.txt", "existing backup does not match stock ORIG sha256; nothing changed\r\n", log);
                return 13;
            }
            log_file_info(log, sizeof(log), &pos, "backup-verified", sz, hex);
        } else if (live_was_v1) {
            append_str(log, sizeof(log), &pos, "backup|missing-on-v1-upgrade\r\n");
            write_stop(rdir, L"backup-bad.txt", "stock ORIG backup missing while live is V1; refusing to back up V1; nothing changed\r\n", log);
            return 13;
        } else {
            /* live_was_orig && backup missing -> create stock backup & verify */
            if (!copy_file_flush(dst, bak, &err) || !hash_file(bak, &sz, hex) || !is_orig(sz, hex)) {
                append_str(log, sizeof(log), &pos, "backup-copy-err|");
                append_uint(log, sizeof(log), &pos, err);
                append_str(log, sizeof(log), &pos, "\r\n");
                log_file_info(log, sizeof(log), &pos, "backup", sz, hex);
                write_stop(rdir, L"backup-failed.txt", "backup copy failed or sha256 mismatch; nothing changed\r\n", log);
                return 14;
            }
            log_file_info(log, sizeof(log), &pos, "backup-created", sz, hex);
        }

        /* 4. Mark changing before modifying live AutoKit.exe */
        w_join(rep, MAX_PATH, rdir, L"changing.txt");
        write_text(rep, "akneon2-install\r\n");

        /* 5. Copy v2 -> live & verify exact SHA-256 */
        if (!copy_file_flush(src, dst, &err) || !hash_file(dst, &sz, hex) || !is_v2(sz, hex)) {
            append_str(log, sizeof(log), &pos, "apply-copy-err|");
            append_uint(log, sizeof(log), &pos, err);
            append_str(log, sizeof(log), &pos, "\r\n");
            log_file_info(log, sizeof(log), &pos, "live-bad", sz, hex);

            /* 6. Automatic verified rollback to stock ORIG from backup */
            if (copy_file_flush(bak, dst, &err) && hash_file(dst, &sz, hex) && is_orig(sz, hex)) {
                log_file_info(log, sizeof(log), &pos, "rollback-ok-orig", sz, hex);
                write_stop(rdir, L"copy-failed.txt", "v2 failed verification; stock ORIG restored and verified\r\n", log);
            } else {
                log_file_info(log, sizeof(log), &pos, "rollback-failed", sz, hex);
                write_stop(rdir, L"rollback-failed.txt", "CRITICAL: rollback failed; run akundo2 stick now\r\n", log);
            }
            return 15;
        }
        log_file_info(log, sizeof(log), &pos, "live-after", sz, hex);
        w_join(rep, MAX_PATH, rdir, L"applied-AutoKit.exe");
        copy_file_flush(dst, rep, &err);
        append_str(log, sizeof(log), &pos, "status|ok\r\n");
        w_join(rep, MAX_PATH, rdir, L"akneon2-result.txt");
        write_text(rep, log);
        w_join(rep, MAX_PATH, rdir, L"akneon2-applied.txt");
        write_text(rep, "ok\r\n");
        return 0;
    }

    if (wstr_eq(args[0], L"restore")) {
        const WCHAR *orig = args[1], *dst = args[2], *bak = args[3], *rdir = args[4];
        append_str(log, sizeof(log), &pos, "mode|restore-orig\r\n");

        /* 1. Verify embedded original payload */
        if (!hash_file(orig, &sz, hex) || !is_orig(sz, hex)) {
            log_file_info(log, sizeof(log), &pos, "payload-orig", sz, hex);
            write_stop(rdir, L"payload-bad.txt", "orig AutoKit.exe payload size/sha256 mismatch; nothing changed\r\n", log);
            return 20;
        }
        log_file_info(log, sizeof(log), &pos, "payload-orig", sz, hex);

        /* 2. Check car backup status (never modify backup) */
        if (file_exists(bak)) {
            if (hash_file(bak, &sz, hex) && is_orig(sz, hex))
                log_file_info(log, sizeof(log), &pos, "backup-verified", sz, hex);
            else
                log_file_info(log, sizeof(log), &pos, "backup-mismatch", sz, hex);
        } else {
            append_str(log, sizeof(log), &pos, "backup|missing\r\n");
        }

        /* 3. Inspect live AutoKit.exe — accept V2, V1, or ORIG */
        if (!hash_file(dst, &sz, hex)) {
            log_file_info(log, sizeof(log), &pos, "live-before", sz, hex);
            append_str(log, sizeof(log), &pos, "note|live-missing-restoring-orig\r\n");
        } else {
            log_file_info(log, sizeof(log), &pos, "live-before", sz, hex);
            if (!is_v2(sz, hex) && !is_v1(sz, hex) && !is_orig(sz, hex)) {
                write_stop(rdir, L"stale.txt", "live AutoKit.exe is neither ORIG, V1, nor V2; nothing changed\r\n", log);
                return 21;
            }
        }

        w_join(rep, MAX_PATH, rdir, L"changing.txt");
        write_text(rep, "akundo2-restore\r\n");

        /* 4. Copy embedded verified ORIG -> live & verify exact SHA-256 */
        if (!copy_file_flush(orig, dst, &err) || !hash_file(dst, &sz, hex) || !is_orig(sz, hex)) {
            append_str(log, sizeof(log), &pos, "restore-copy-err|");
            append_uint(log, sizeof(log), &pos, err);
            append_str(log, sizeof(log), &pos, "\r\n");
            log_file_info(log, sizeof(log), &pos, "live-after-bad", sz, hex);
            write_stop(rdir, L"copy-failed.txt", "restore failed or sha256 mismatch\r\n", log);
            return 22;
        }
        log_file_info(log, sizeof(log), &pos, "live-after", sz, hex);
        w_join(rep, MAX_PATH, rdir, L"applied-AutoKit.exe");
        copy_file_flush(dst, rep, &err);
        append_str(log, sizeof(log), &pos, "status|ok\r\n");
        w_join(rep, MAX_PATH, rdir, L"akneon2-result.txt");
        write_text(rep, log);
        w_join(rep, MAX_PATH, rdir, L"akneon2-restored.txt");
        write_text(rep, "ok\r\n");
        return 0;
    }

    return 3;
}
