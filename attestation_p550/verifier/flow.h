/*
 * flow.h — attester と verifier で共有する手順の部品。
 * ../attestation の attest_flow.c から切り出したもの。
 *
 * 測定値のラベル、Quote の対象 PCR、Quote の判定(Q2〜Q8)と
 * 攻撃・誤りの検知(N1〜N4)の表示をまとめる。
 */
#ifndef FLOW_H
#define FLOW_H

#include <stdint.h>

#include <openssl/evp.h>
#include <tss2/tss2_tpm2_types.h>

#include "attester.h"
#include "verifier.h"

#define NONCE_LEN ATT_NONCE_LEN
#define CRED_LEN  32

/* PCR16 に記録する測定値の元になるラベル(両側で同じ値を使う) */
#define M_GOOD_LABEL "attest_flow: expected measurement"
#define M_BAD_LABEL  "attest_flow: tampered measurement"

/* sha256 バンクの PCR0〜7 と PCR16 */
void make_selection(TPML_PCR_SELECTION *sel);

/* 測定値の代わり: ラベル文字列の SHA-256 */
void measurement_of(const char *label, uint8_t out[32]);

/* Q2〜Q8 を表示する */
void flow_report_quote(const quote_result *qr);

/* N1〜N3: 正しい Quote を、新しい nonce・改ざん・別の鍵で検証し直す */
void flow_negative_offline(const TPM2B_ATTEST *quote,
                           const TPMT_SIGNATURE *sig, EVP_PKEY *ak,
                           const uint8_t nonce[NONCE_LEN],
                           const TPML_PCR_SELECTION *sel,
                           const pcr_values *pcrs, const uint8_t ref16[32]);

/* N4: 測定値を変えた Quote の検証結果(qr)を判定する */
void flow_report_n4(const quote_result *qr);

#endif
