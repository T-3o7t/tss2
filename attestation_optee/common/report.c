/*
 * report.c — テスト結果の表示と集計。report.h を参照。
 */
#include <stdarg.h>
#include <stdio.h>

#include <tss2/tss2_rc.h>

#include "report.h"

static int n_pass, n_fail, n_skip;

void rp_group(const char *title)
{
    printf("\n== %s ==\n", title);
}

int rp_check(const char *id, const char *name, int cond, const char *fmt, ...)
{
    if (cond) {
        printf("[PASS] %-3s %s\n", id, name);
        n_pass++;
    } else {
        va_list ap;

        printf("[FAIL] %-3s %s: ", id, name);
        va_start(ap, fmt);
        vprintf(fmt, ap);
        va_end(ap);
        printf("\n");
        n_fail++;
    }
    return cond;
}

void rp_skip(const char *id, const char *name, const char *why)
{
    printf("[SKIP] %-3s %s: %s\n", id, name, why);
    n_skip++;
}

void rp_info_hex(const char *label, const uint8_t *p, size_t n)
{
    size_t i;

    printf("       %s", label);
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

void rp_info(const char *fmt, ...)
{
    va_list ap;

    printf("       ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

const char *rp_rc_str(TSS2_RC rc)
{
    return rc == TSS2_RC_SUCCESS ? "成功" : Tss2_RC_Decode(rc);
}

int rp_finish(void)
{
    printf("\n結果: PASS %d / FAIL %d / SKIP %d\n", n_pass, n_fail, n_skip);
    if (n_fail == 0 && n_pass == 0)
        return 2;
    return n_fail ? 1 : 0;
}
