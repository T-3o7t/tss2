/*
 * report.h — テスト結果の表示と集計。attester・verifier で共有する。
 */
#ifndef REPORT_H
#define REPORT_H

#include <stddef.h>
#include <stdint.h>

#include <tss2/tss2_common.h>

void rp_group(const char *title);
/* cond が真なら PASS、偽なら fmt を理由として FAIL。cond を返す */
int rp_check(const char *id, const char *name, int cond, const char *fmt, ...);
void rp_skip(const char *id, const char *name, const char *why);
void rp_info(const char *fmt, ...);
void rp_info_hex(const char *label, const uint8_t *p, size_t n);
const char *rp_rc_str(TSS2_RC rc);

/* 集計を表示し、終了コードを返す(0=全項目合格、1=不合格あり、2=判定なし) */
int rp_finish(void);

#endif
