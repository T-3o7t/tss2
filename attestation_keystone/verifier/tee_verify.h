/*
 * tee_verify.h — Verifier が TEE のレポートを検証するための口。TEE ごとに
 * 実装する(このディレクトリでは tv_keystone.c)。OpenSSL を使う。
 *
 * 検証に使う公開鍵と Reference Value は、challenge のときに --state の
 * ディレクトリへ保存し、verify ではそこから読む。
 */
#ifndef TEE_VERIFY_H
#define TEE_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#include "tee.h"

/* TEE 固有のオプション。opt を使ったら 1、知らなければ 0、値が不正なら -1 */
int tv_parse_opt(const char *opt, const char *val);
/* usage に足す行 */
const char *tv_usage(void);

/* challenge: オプションの Reference Value と、keys/ にある TEE の公開情報を
 * 確かめて state に保存する。T0 を表示する。0=成功 */
int tv_challenge(const char *keys, const char *state);

/* verify: state から読み込む。0=成功(失敗なら why へ) */
int tv_load(const char *state, char *why, size_t wcap);

typedef struct {
    int parsed;              /* レポートの形が正しい */
    int signature;           /* TEE の鍵による署名が正しい */
    int measurement;         /* TEE の測定値が Reference Value と一致 */
    uint8_t rd[TEE_RD_LEN];  /* レポートに入っていた rd(parsed のとき) */
    char why[200];           /* 最初の不合格の理由 */
} tv_result;

void tv_appraise(const uint8_t *report, size_t len, tv_result *r);

/* レポートの中の rd の位置(N5 で改ざんする場所) */
size_t tv_rd_offset(void);

/* レポートの中身(測定値など)を rp_info で表示する */
void tv_print(const uint8_t *report, size_t len);

#endif
