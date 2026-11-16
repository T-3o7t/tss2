/*
 * tee.h — 通常世界(Attester)と TEE の間で受け渡すデータの決まり。
 * Attester・TEE・Verifier の3者で共有する(TEE 側でも使えるように、
 * 標準の型だけで書く)。
 *
 * respond のときの流れ:
 *   1. Attester が ActivateCredential で secret S(32B)を取り出す
 *   2. S、Verifier の nonce_T、AK の Name を TEE に渡す(tee_input)
 *   3. TEE は次を計算する
 *        tag = HMAC-SHA256(S, TEE_TAG_LABEL ‖ nonce_T ‖ AKName)
 *        rd  = SHA-256(TEE_RD_LABEL ‖ nonce_T ‖ AKName ‖ tag)
 *      rd を TEE のレポート(TEE の鍵で署名されたもの)に入れ、
 *      tag とレポートを返す
 *   4. Attester は SHA-256(レポート)を PCR16 に extend して Quote する
 * Verifier は、レポートの署名・測定値、rd、tag(S を知っているのは
 * Verifier と TPM だけ)、PCR16 を確かめる。
 */
#ifndef TEE_H
#define TEE_H

#include <stdint.h>

#define TEE_SECRET_LEN 32
#define TEE_NONCE_LEN  32
#define TEE_TAG_LEN    32
#define TEE_RD_LEN     32
#define TEE_NAME_MAX   68 /* TPM2B_NAME の最大長 */

/* ラベル(終端の NUL は含めない) */
#define TEE_TAG_LABEL "tss2-attest: credential in TEE"
#define TEE_RD_LABEL  "tss2-attest: TEE report data"

/* 通常世界 → TEE */
typedef struct {
    uint8_t secret[TEE_SECRET_LEN]; /* ActivateCredential で取り出した S */
    uint8_t nonce[TEE_NONCE_LEN];   /* Verifier の nonce_T */
    uint32_t name_len;              /* AK の Name の長さ */
    uint8_t name[TEE_NAME_MAX];
} tee_input;

/* 受け渡しファイル(chal/ と resp/) */
#define TEE_F_NONCE  "nonce_tee.bin"  /* chal: nonce_T */
#define TEE_F_REPORT "tee_report.bin" /* resp: TEE のレポート */
#define TEE_F_TAG    "tee_tag.bin"    /* resp: tag */

/* レポートの最大長 */
#define TEE_REPORT_MAX 2048

#endif
