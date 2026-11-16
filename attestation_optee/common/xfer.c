/*
 * xfer.c — 受け渡しファイルの読み書き。xfer.h を参照。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <tss2/tss2_mu.h>

#include "xfer.h"

static int join(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

int xf_mkdir(const char *dir)
{
    if (mkdir(dir, 0755) == 0 || errno == EEXIST)
        return 0;
    fprintf(stderr, "%s を作れない: %s\n", dir, strerror(errno));
    return -1;
}

int xf_exists(const char *dir, const char *name)
{
    char path[1024];
    struct stat st;

    return join(path, sizeof(path), dir, name) == 0 && stat(path, &st) == 0;
}

int xf_write(const char *dir, const char *name, const void *p, size_t n)
{
    char path[1024];
    FILE *f;
    int ok;

    if (join(path, sizeof(path), dir, name) < 0)
        return -1;
    f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "%s に書けない: %s\n", path, strerror(errno));
        return -1;
    }
    ok = fwrite(p, 1, n, f) == n;
    ok &= fclose(f) == 0;
    return ok ? 0 : -1;
}

int xf_read_path(const char *path, uint8_t **p, size_t *n)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t len = 0, cap = 0;

    *p = NULL;
    *n = 0;
    if (!f)
        return -1;
    for (;;) {
        size_t got;

        if (len == cap) {
            uint8_t *nb;

            cap = cap ? cap * 2 : 4096;
            nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                fclose(f);
                return -1;
            }
            buf = nb;
        }
        got = fread(buf + len, 1, cap - len, f);
        len += got;
        if (got == 0)
            break;
    }
    if (ferror(f)) {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *p = buf;
    *n = len;
    return 0;
}

int xf_read(const char *dir, const char *name, uint8_t **p, size_t *n)
{
    char path[1024];

    if (join(path, sizeof(path), dir, name) < 0)
        return -1;
    return xf_read_path(path, p, n);
}

int xf_read_exact(const char *dir, const char *name, void *p, size_t n)
{
    uint8_t *buf;
    size_t len;
    int ok;

    if (xf_read(dir, name, &buf, &len) < 0)
        return -1;
    ok = len == n;
    if (ok)
        memcpy(p, buf, n);
    free(buf);
    return ok ? 0 : -1;
}

int xf_write_rc(const char *dir, const char *name, TSS2_RC rc)
{
    char s[16];
    int n = snprintf(s, sizeof(s), "0x%08x\n", rc);

    return xf_write(dir, name, s, (size_t)n);
}

int xf_read_rc(const char *dir, const char *name, TSS2_RC *rc)
{
    uint8_t *buf;
    size_t len;
    char s[16];
    char *end;
    unsigned long v;

    if (xf_read(dir, name, &buf, &len) < 0)
        return -1;
    if (len == 0 || len >= sizeof(s)) {
        free(buf);
        return -1;
    }
    memcpy(s, buf, len);
    s[len] = 0;
    free(buf);
    v = strtoul(s, &end, 16);
    if (end == s)
        return -1;
    *rc = (TSS2_RC)v;
    return 0;
}

int xf_write_pcrs(const char *dir, const char *name, const pcr_values *v)
{
    uint8_t buf[sizeof(v->have) + sizeof(v->value)];

    memcpy(buf, v->have, sizeof(v->have));
    memcpy(buf + sizeof(v->have), v->value, sizeof(v->value));
    return xf_write(dir, name, buf, sizeof(buf));
}

int xf_read_pcrs(const char *dir, const char *name, pcr_values *v)
{
    uint8_t buf[sizeof(v->have) + sizeof(v->value)];

    if (xf_read_exact(dir, name, buf, sizeof(buf)) < 0)
        return -1;
    memcpy(v->have, buf, sizeof(v->have));
    memcpy(v->value, buf + sizeof(v->have), sizeof(v->value));
    return 0;
}

/* マーシャル形式の大きさは構造体の大きさを超えない */
#define XF_DEFINE(T)                                                       \
    int xf_write_##T(const char *dir, const char *name, const T *v)       \
    {                                                                      \
        uint8_t buf[sizeof(T)];                                            \
        size_t off = 0;                                                    \
                                                                           \
        if (Tss2_MU_##T##_Marshal(v, buf, sizeof(buf), &off) !=            \
            TSS2_RC_SUCCESS)                                               \
            return -1;                                                     \
        return xf_write(dir, name, buf, off);                              \
    }                                                                      \
                                                                           \
    int xf_read_##T(const char *dir, const char *name, T *v)              \
    {                                                                      \
        uint8_t *buf;                                                      \
        size_t len, off = 0;                                               \
        int ok;                                                            \
                                                                           \
        if (xf_read(dir, name, &buf, &len) < 0)                            \
            return -1;                                                     \
        memset(v, 0, sizeof(*v));                                          \
        ok = Tss2_MU_##T##_Unmarshal(buf, len, &off, v) ==                 \
                 TSS2_RC_SUCCESS &&                                        \
             off == len;                                                   \
        free(buf);                                                         \
        return ok ? 0 : -1;                                                \
    }

XF_DEFINE(TPM2B_PUBLIC)
XF_DEFINE(TPM2B_NAME)
XF_DEFINE(TPM2B_DIGEST)
XF_DEFINE(TPM2B_ID_OBJECT)
XF_DEFINE(TPM2B_ENCRYPTED_SECRET)
XF_DEFINE(TPM2B_ATTEST)
XF_DEFINE(TPMT_SIGNATURE)
