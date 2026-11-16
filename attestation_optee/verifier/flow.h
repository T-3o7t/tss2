/*
 * flow.h — Verifier の手順の部品。
 * ../attestation の attest_flow.c から切り出したもの。
 *
 * Verifier 側の、Quote の判定(Q2〜Q8)と攻撃・誤りの検知(N1〜N4)の
 * 表示をまとめる。PCR16 の測定値は TEE のレポートのハッシュ(tee.h)。
 */
#ifndef FLOW_H
#define FLOW_H

#include <stdint.h>

#include <openssl/evp.h>
#include <tss2/tss2_tpm2_types.h>

#include "attester.h"
#include "common.h"
#include "verifier.h"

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
