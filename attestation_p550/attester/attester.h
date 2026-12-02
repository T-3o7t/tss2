/*
 * attester.h — Attester 側: ESAPI で TPM を直接操作する。
 *
 * EK はTCG EK Credential Profile のテンプレート L-2(ECC P-256)で endorsement
 * 階層に、AK は ECC P-256 / ECDSA-SHA256 の restricted 署名鍵として owner
 * 階層に、どちらも primary key として作る(seed から決まるので同じ TPM では
 * 毎回同じ鍵になる)。
 *
 * 実機向けに、TPM に既に永続化されている EK / AK(IAK)を使う関数と、
 * NV(EK 証明書など)を読む関数も持つ。
 */
#ifndef ATTESTER_H
#define ATTESTER_H

#include <stdint.h>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

/* Quote の対象にする PCR の上限(sha256 バンクの PCR0〜23) */
#define ATT_MAX_PCR 24
#define ATT_NONCE_LEN 32

/* TCG の慣例・仕様で決まっているハンドル */
#define ATT_EK_ECC_HANDLE  0x81010002 /* ECC EK の永続ハンドル(慣例) */
#define ATT_AK_HANDLE      0x81000100 /* --persist で AK を置く既定の場所 */
#define ATT_NV_EK_CERT_RSA 0x01C00002 /* RSA 2048 EK 証明書 */
#define ATT_NV_EK_CERT_ECC 0x01C0000A /* ECC P-256 EK 証明書 */

typedef struct {
    TSS2_TCTI_CONTEXT *tcti;
    ESYS_CONTEXT *ectx;
    ESYS_TR ek;
    ESYS_TR ak;
    int ek_persistent; /* 永続鍵なら終了時に Flush せず Close だけする */
    int ak_persistent;
} attester;

/* sha256 バンクの PCR 値。have[i] が立っている番号だけ value[i] が有効 */
typedef struct {
    uint8_t have[ATT_MAX_PCR];
    uint8_t value[ATT_MAX_PCR][32];
} pcr_values;

/* tcti_str が NULL なら tctildr の既定(環境変数 TPM2TOOLS_TCTI など) */
TSS2_RC att_init(attester *a, const char *tcti_str);
void att_fini(attester *a);

TSS2_RC att_create_ek(attester *a, TPM2B_PUBLIC *out);
TSS2_RC att_create_ak(attester *a, TPM2B_PUBLIC *out);
/* TPM が保持している AK の Name */
TSS2_RC att_ak_name(attester *a, TPM2B_NAME *out);

/* AK(activateHandle)と EK(keyHandle)で credential を復元する */
TSS2_RC att_activate(attester *a, const TPM2B_ID_OBJECT *blob,
                     const TPM2B_ENCRYPTED_SECRET *secret,
                     TPM2B_DIGEST *out);

/* PCR16 をリセットして measurement(32B)を1回 extend する */
TSS2_RC att_measure(attester *a, const uint8_t measurement[32]);

TSS2_RC att_quote(attester *a, const uint8_t *nonce, size_t nonce_len,
                  const TPML_PCR_SELECTION *sel, TPM2B_ATTEST *quote,
                  TPMT_SIGNATURE *sig);
TSS2_RC att_pcr_read(attester *a, const TPML_PCR_SELECTION *sel,
                     pcr_values *out);

/* 1回分の証拠: 測定値を PCR16 に記録し、nonce 付きで Quote し、PCR を読む */
typedef struct {
    uint8_t nonce[ATT_NONCE_LEN];
    TPM2B_ATTEST quote;
    TPMT_SIGNATURE sig;
    pcr_values pcrs;
} evidence;

TSS2_RC att_collect(attester *a, const TPML_PCR_SELECTION *sel,
                    const uint8_t measurement[32],
                    const uint8_t nonce[ATT_NONCE_LEN], evidence *ev);

/* ---- 実機向け: 既存の鍵・証明書を調べて使う ---- */

/* handle の永続鍵の公開部分。存在しなければ TPM のエラーを返す */
TSS2_RC att_read_public(attester *a, TPM2_HANDLE handle, TPM2B_PUBLIC *out);

/* 永続鍵 handle を EK / AK として使う */
TSS2_RC att_use_ek(attester *a, TPM2_HANDLE handle, TPM2B_PUBLIC *out);
TSS2_RC att_use_ak(attester *a, TPM2_HANDLE handle, TPM2B_PUBLIC *out);

/* 作った EK / AK を owner 認可で handle に永続化する(EvictControl) */
TSS2_RC att_persist_ek(attester *a, TPM2_HANDLE handle);
TSS2_RC att_persist_ak(attester *a, TPM2_HANDLE handle);

/* first 以降のハンドル(永続鍵なら TPM2_PERSISTENT_FIRST、NV なら
 * TPM2_NV_INDEX_FIRST)を最大 cap 個列挙する。同じ種類の範囲だけを返す */
TSS2_RC att_list_handles(attester *a, TPM2_HANDLE first, TPM2_HANDLE *out,
                         size_t cap, size_t *n);

/* NV インデックスのデータ長と属性 */
TSS2_RC att_nv_info(attester *a, TPM2_HANDLE index, uint16_t *size,
                    TPMA_NV *attrs);

/* NV インデックス全体を読む。*out は呼び出し側が free する */
TSS2_RC att_nv_read(attester *a, TPM2_HANDLE index, uint8_t **out,
                    size_t *len);

#endif
