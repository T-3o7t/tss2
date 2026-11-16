/*
 * keycheck.c — EK・AK の公開鍵の属性の検査。keycheck.h を参照。
 */
#include <stdio.h>

#include "keycheck.h"

#define WHY(...) snprintf(why, wcap, __VA_ARGS__)

int vf_check_ek(const TPM2B_PUBLIC *ek, char *why, size_t wcap)
{
    const TPMT_PUBLIC *p = &ek->publicArea;
    const TPMA_OBJECT need = TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;

    if (p->type != TPM2_ALG_ECC ||
        p->parameters.eccDetail.curveID != TPM2_ECC_NIST_P256)
        return WHY("ECC P-256 でない"), -1;
    /* makecred.c は KDF のハッシュと暗号を決め打ちしている */
    if (p->nameAlg != TPM2_ALG_SHA256)
        return WHY("nameAlg が SHA-256 でない (0x%x)", p->nameAlg), -1;
    if (p->parameters.eccDetail.symmetric.algorithm != TPM2_ALG_AES ||
        p->parameters.eccDetail.symmetric.keyBits.aes != 128 ||
        p->parameters.eccDetail.symmetric.mode.aes != TPM2_ALG_CFB)
        return WHY("symmetric が AES-128-CFB でない"), -1;
    if ((p->objectAttributes & need) != need ||
        (p->objectAttributes & TPMA_OBJECT_SIGN_ENCRYPT))
        return WHY("restricted decrypt 鍵でない"), -1;
    return 0;
}

int vf_check_ak(const TPM2B_PUBLIC *ak, char *why, size_t wcap)
{
    const TPMT_PUBLIC *p = &ak->publicArea;
    const TPMA_OBJECT need =
        TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
        TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_RESTRICTED |
        TPMA_OBJECT_SIGN_ENCRYPT;

    if (p->type != TPM2_ALG_ECC ||
        p->parameters.eccDetail.curveID != TPM2_ECC_NIST_P256)
        return WHY("ECC P-256 でない"), -1;
    if (p->nameAlg != TPM2_ALG_SHA256)
        return WHY("nameAlg が SHA-256 でない"), -1;
    /* restricted でない署名鍵は、TPM 外で作ったデータにも署名できるので
     * Quote の根拠にならない。fixedTPM でなければ TPM の外に出せる */
    if ((p->objectAttributes & need) != need ||
        (p->objectAttributes & TPMA_OBJECT_DECRYPT))
        return WHY("restricted・fixedTPM・fixedParent・sensitiveDataOrigin の"
                   "署名鍵でない (attr=0x%x)", p->objectAttributes), -1;
    if (p->parameters.eccDetail.scheme.scheme != TPM2_ALG_ECDSA ||
        p->parameters.eccDetail.scheme.details.ecdsa.hashAlg !=
            TPM2_ALG_SHA256)
        return WHY("署名方式が ECDSA-SHA256 でない"), -1;
    return 0;
}
