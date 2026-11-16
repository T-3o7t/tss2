/*
 * tee_fake.c — tee_backend.h の、TA と attestation PTA を真似る実装。
 * WSL で swtpm と組み合わせて流れを確かめるため(make run)だけに使う。
 * 本物の TEE ではないので、QEMU では使わない。
 *
 * --tee DIR に RSA-3072 鍵(fake_pta.pem)を作って PTA の鍵の代わりにし、
 * TA の digest には SHA-256(FAKE_TA_ID) を使う(make run が ta.refv を作る)。
 * tag・rd は sha256.c で、レポートは OP-TEE と同じ形で作る。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include "sha256.h"
#include "tee_attest_ta.h"
#include "tee_backend.h"
#include "xfer.h"

#define FAKE_TA_ID "tss2-attest fake TA"

struct tee_ctx {
    EVP_PKEY *key;
};

const char *tee_name(void)
{
    return "OP-TEE(偽物: tee_fake.c)";
}

int tee_open(tee_ctx **out, const char *arg, char *why, size_t wcap)
{
    char path[512];
    FILE *f;
    tee_ctx *t = calloc(1, sizeof(*t));

    *out = NULL;
    if (!t)
        return snprintf(why, wcap, "メモリ不足"), -1;
    snprintf(path, sizeof(path), "%s/fake_pta.pem", arg ? arg : ".");
    f = fopen(path, "r");
    if (f) {
        t->key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
        fclose(f);
    } else {
        t->key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);
        f = fopen(path, "w");
        if (t->key && f)
            PEM_write_PrivateKey(f, t->key, NULL, NULL, 0, NULL, NULL);
        if (f)
            fclose(f);
    }
    if (!t->key) {
        free(t);
        return snprintf(why, wcap, "%s を読めない・作れない", path), -1;
    }
    *out = t;
    return 0;
}

void tee_close(tee_ctx *t)
{
    if (!t)
        return;
    EVP_PKEY_free(t->key);
    free(t);
}

int tee_keys(tee_ctx *t, const char *out, char *why, size_t wcap)
{
    BIGNUM *e = NULL, *n = NULL;
    uint8_t eb[16], nb[TEE_OPTEE_SIG_MAX];
    int elen, nlen, ok;

    EVP_PKEY_get_bn_param(t->key, OSSL_PKEY_PARAM_RSA_E, &e);
    EVP_PKEY_get_bn_param(t->key, OSSL_PKEY_PARAM_RSA_N, &n);
    elen = e ? BN_bn2bin(e, eb) : -1;
    nlen = n ? BN_bn2bin(n, nb) : -1;
    ok = elen > 0 && nlen > 0 && xf_write(out, TEE_F_PTA_E, eb, elen) == 0 &&
         xf_write(out, TEE_F_PTA_N, nb, nlen) == 0;
    BN_free(e);
    BN_free(n);
    snprintf(why, wcap, ok ? "偽の PTA の公開鍵: RSA-%d" : "書き込めない",
             nlen * 8);
    return ok ? 0 : -1;
}

int tee_respond(tee_ctx *t, const tee_input *in, uint8_t tag[TEE_TAG_LEN],
                uint8_t *report, size_t cap, size_t *rlen, char *why,
                size_t wcap)
{
    hmac_sha256_ctx h;
    sha256_ctx c;
    EVP_MD_CTX *md;
    EVP_PKEY_CTX *pctx = NULL;
    size_t slen = cap - TEE_OPTEE_OFF_SIG;
    int ok;

    if (cap < TEE_OPTEE_OFF_SIG + TEE_OPTEE_SIG_MAX || in->name_len > TEE_NAME_MAX)
        return snprintf(why, wcap, "引数が不正"), -1;
    hmac_sha256_init(&h, in->secret, TEE_SECRET_LEN);
    hmac_sha256_update(&h, TEE_TAG_LABEL, sizeof(TEE_TAG_LABEL) - 1);
    hmac_sha256_update(&h, in->nonce, TEE_NONCE_LEN);
    hmac_sha256_update(&h, in->name, in->name_len);
    hmac_sha256_final(&h, tag);

    sha256_init(&c);
    sha256_update(&c, TEE_RD_LABEL, sizeof(TEE_RD_LABEL) - 1);
    sha256_update(&c, in->nonce, TEE_NONCE_LEN);
    sha256_update(&c, in->name, in->name_len);
    sha256_update(&c, tag, TEE_TAG_LEN);
    sha256_final(&c, report + TEE_OPTEE_OFF_RD);
    sha256(FAKE_TA_ID, sizeof(FAKE_TA_ID) - 1, report + TEE_OPTEE_OFF_DIGEST);

    md = EVP_MD_CTX_new();
    ok = md &&
         EVP_DigestSignInit(md, &pctx, EVP_sha256(), NULL, t->key) > 0 &&
         EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
         EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) > 0 &&
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, 32) > 0 &&
         EVP_DigestSign(md, report + TEE_OPTEE_OFF_SIG, &slen, report,
                        TEE_OPTEE_OFF_SIG) > 0;
    EVP_MD_CTX_free(md);
    if (!ok)
        return snprintf(why, wcap, "署名できない"), -1;
    *rlen = TEE_OPTEE_OFF_SIG + slen;
    snprintf(why, wcap, "レポート %zu バイト(偽物)", *rlen);
    return 0;
}
