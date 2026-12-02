/*
 * tee_attest_ta.h — tss2-attest TA のコマンド。TA・CA(attester)・Verifier で共有する。
 *
 * TEE_ATTEST_CMD_GET_PUBKEY
 *   [out] memref[0] = attestation PTA の公開鍵の e(ビッグエンディアン)
 *   [out] memref[1] = n(ビッグエンディアン)
 * TEE_ATTEST_CMD_RESPOND
 *   [in]  memref[0] = tee_input(tee.h)
 *   [out] memref[1] = tag(32B)
 *   [out] memref[2] = レポート: rd(32) ‖ digest(32) ‖ sig
 *         digest は TA の署名付きヘッダ(shdr)の SHA-256、
 *         sig は PTA の RSASSA-PSS(MGF1-SHA256、salt 32B)で、
 *         署名の対象は rd ‖ digest(PTA の nonce に rd を渡す)
 */
#ifndef TEE_ATTEST_TA_H
#define TEE_ATTEST_TA_H

#define TEE_ATTEST_TA_UUID                                   \
    {                                                        \
        0x6c40fc2e, 0xcc46, 0x49b4,                          \
        {                                                    \
            0xa9, 0xe6, 0x76, 0x76, 0x4a, 0x11, 0x60, 0x57   \
        }                                                    \
    }
#define TEE_ATTEST_TA_UUID_STR "6c40fc2e-cc46-49b4-a9e6-76764a116057"

#define TEE_ATTEST_CMD_GET_PUBKEY 1
#define TEE_ATTEST_CMD_RESPOND    2

/* レポートの中の位置 */
#define TEE_OPTEE_OFF_RD     0
#define TEE_OPTEE_OFF_DIGEST 32
#define TEE_OPTEE_OFF_SIG    64
#define TEE_OPTEE_SIG_MAX    512 /* RSA-4096 まで */

/* .ta ファイル内の shdr digest の位置(struct shdr の 20B の固定部の直後) */
#define TEE_OPTEE_TA_DIGEST_OFF 20

/* keys/ に書く PTA の公開鍵 */
#define TEE_F_PTA_E "pta_pub.e"
#define TEE_F_PTA_N "pta_pub.n"

#endif
