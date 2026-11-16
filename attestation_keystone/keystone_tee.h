/*
 * keystone_tee.h — Keystone の enclave(eapp)と host(attester)の間の決まりと、
 * SM が作る report の形。eapp・host・Verifier で共有する。
 *
 * ocall:
 *   OCALL_GET_INPUT   戻り値 = tee_input(tee.h)。eapp は共有メモリから
 *                     enclave 内にコピーしてから使う
 *   OCALL_PUT_RESULT  引数 = keystone_result(tag と report)
 *   OCALL_PRINT       引数 = 文字列(デバッグ用)
 *
 * report(attest_enclave が返す 2048B。Keystone SDK の report_t と同じ並び。
 * 多バイト整数は RISC-V のリトルエンディアン):
 *   enclave.hash(64) ‖ enclave.data_len(8) ‖ enclave.data(1024) ‖
 *   enclave.signature(64) ‖ sm.hash(64) ‖ sm.public_key(32) ‖
 *   sm.signature(64) ‖ dev_public_key(32)
 * 署名は SHA3-512 を使う Ed25519 の変種:
 *   sm.signature      = dev 鍵で sm.hash ‖ sm.public_key に署名
 *   enclave.signature = SM 鍵で enclave.hash ‖ data_len ‖ data[0..data_len] に署名
 * data には rd(tee.h、32B)を入れる。
 */
#ifndef KEYSTONE_TEE_H
#define KEYSTONE_TEE_H

#include <stdint.h>

#include "tee.h"

#define OCALL_PRINT      1
#define OCALL_GET_INPUT  2
#define OCALL_PUT_RESULT 3

#define KS_REPORT_LEN   2048
#define KS_MDSIZE       64 /* SHA3-512 */
#define KS_SIG_LEN      64
#define KS_PUBKEY_LEN   32
#define KS_DATA_MAXLEN  1024

#define KS_OFF_ENCL_HASH  0
#define KS_OFF_DATA_LEN   (KS_MDSIZE)
#define KS_OFF_DATA       (KS_MDSIZE + 8)
#define KS_OFF_ENCL_SIG   (KS_OFF_DATA + KS_DATA_MAXLEN)
#define KS_OFF_SM_HASH    (KS_OFF_ENCL_SIG + KS_SIG_LEN)
#define KS_OFF_SM_PUBKEY  (KS_OFF_SM_HASH + KS_MDSIZE)
#define KS_OFF_SM_SIG     (KS_OFF_SM_PUBKEY + KS_PUBKEY_LEN)
#define KS_OFF_DEV_PUBKEY (KS_OFF_SM_SIG + KS_SIG_LEN)

/* enclave → host */
typedef struct {
    uint8_t tag[TEE_TAG_LEN];
    uint8_t report[KS_REPORT_LEN];
} keystone_result;

#endif
