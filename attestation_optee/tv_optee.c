/*
 * tv_optee.c — tee_verify.h の OP-TEE 実装。
 *
 * レポート = rd(32) ‖ digest(32) ‖ sig(ta/include/tee_attest_ta.h)
 *   署名: attestation PTA の鍵による RSASSA-PSS(MGF1-SHA256、salt 32B)、
 *         対象は rd ‖ digest
 *   測定値: digest(TA の署名付きヘッダの SHA-256)を、.ta ファイルの
 *           オフセット 20 の 32B(build-optee.sh が ta.refv にする)と比べる
 *
 * PTA の公開鍵はデバイスの中で作られ、keys のときに TA から取り出す。
 * 製造元の証明書は無いので、初めて受け取った鍵を信じる(TOFU)。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

#include "report.h"
#include "tee_attest_ta.h"
#include "tee_verify.h"
#include "xfer.h"

#define F_REF "ta.refv"

static const char *opt_ta_ref;
static EVP_PKEY *pta_key;
static uint8_t ta_ref[32];

int tv_parse_opt(const char *opt, const char *val)
{
    if (strcmp(opt, "--ta-ref") != 0)
        return 0;
    opt_ta_ref = val;
    return 1;
}

const char *tv_usage(void)
{
    return "       (challenge) --ta-ref FILE   TA の digest(build/ta.refv)\n";
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* "sha256:<64 桁>" の行を読む */
static int read_refv(const char *path, uint8_t out[32])
{
    uint8_t *p;
    size_t n, i;
    const char *s;

    if (xf_read_path(path, &p, &n) < 0)
        return -1;
    if (n < 7 + 64 || memcmp(p, "sha256:", 7) != 0) {
        free(p);
        return -1;
    }
    s = (const char *)p + 7;
    for (i = 0; i < 32; i++) {
        int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);

        if (h < 0 || l < 0) {
            free(p);
            return -1;
        }
        out[i] = (uint8_t)(h << 4 | l);
    }
    free(p);
    return 0;
}

static EVP_PKEY *rsa_from_en(const uint8_t *e, size_t elen, const uint8_t *n,
                             size_t nlen)
{
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    BIGNUM *be = BN_bin2bn(e, (int)elen, NULL);
    BIGNUM *bn = BN_bin2bn(n, (int)nlen, NULL);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    OSSL_PARAM *params = NULL;
    EVP_PKEY *pkey = NULL;

    if (bld && be && bn && ctx &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn) &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, be) &&
        (params = OSSL_PARAM_BLD_to_param(bld)) != NULL &&
        EVP_PKEY_fromdata_init(ctx) > 0)
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    BN_free(be);
    BN_free(bn);
    OSSL_PARAM_BLD_free(bld);
    return pkey;
}

/* dir の pta_pub.e・pta_pub.n を読む。e・n の生データも返す */
static EVP_PKEY *load_pta(const char *dir, uint8_t **e, size_t *elen,
                          uint8_t **n, size_t *nlen)
{
    EVP_PKEY *k;

    *e = *n = NULL;
    if (xf_read(dir, TEE_F_PTA_E, e, elen) < 0 ||
        xf_read(dir, TEE_F_PTA_N, n, nlen) < 0)
        return NULL;
    k = rsa_from_en(*e, *elen, *n, *nlen);
    return k;
}

int tv_challenge(const char *keys, const char *state)
{
    uint8_t *e = NULL, *n = NULL;
    size_t elen = 0, nlen = 0;
    EVP_PKEY *k;
    int ok, ref_ok = 0;

    rp_group("T TEE の検証に使うもの");
    k = load_pta(keys, &e, &elen, &n, &nlen);
    ok = rp_check("T0", "attestation PTA の公開鍵を読める", k != NULL,
                  "%s/%s・%s が無いか、RSA 鍵として読めない", keys,
                  TEE_F_PTA_E, TEE_F_PTA_N);
    if (ok)
        rp_info("RSA-%zu(デバイスの中で作られた鍵。初回に受け取ったものを"
                "信じる)", nlen * 8);
    if (!opt_ta_ref) {
        rp_info("--ta-ref が無いので、T3(TA の測定値)は verify で SKIP になる");
    } else if (read_refv(opt_ta_ref, ta_ref) < 0) {
        fprintf(stderr, "%s を sha256:<64桁> として読めない\n", opt_ta_ref);
        ok = 0;
    } else {
        rp_info_hex("TA の Reference Value: ", ta_ref, 32);
        ref_ok = 1;
    }
    if (ok && (xf_write(state, TEE_F_PTA_E, e, elen) < 0 ||
               xf_write(state, TEE_F_PTA_N, n, nlen) < 0 ||
               (ref_ok && xf_write(state, F_REF, ta_ref, 32) < 0)))
        ok = 0;
    EVP_PKEY_free(k);
    free(e);
    free(n);
    return ok ? 0 : -1;
}

static int have_ref;

int tv_load(const char *state, char *why, size_t wcap)
{
    uint8_t *e, *n;
    size_t elen, nlen;

    pta_key = load_pta(state, &e, &elen, &n, &nlen);
    free(e);
    free(n);
    if (!pta_key)
        return snprintf(why, wcap, "%s/ に PTA の公開鍵が無い", state), -1;
    have_ref = xf_read_exact(state, F_REF, ta_ref, 32) == 0;
    return 0;
}

size_t tv_rd_offset(void)
{
    return TEE_OPTEE_OFF_RD;
}

static int pss_verify(const uint8_t *msg, size_t mlen, const uint8_t *sig,
                      size_t slen)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;

    if (md && EVP_DigestVerifyInit(md, &pctx, EVP_sha256(), NULL, pta_key) > 0 &&
        EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, 32) > 0)
        ok = EVP_DigestVerify(md, sig, slen, msg, mlen) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}

void tv_appraise(const uint8_t *report, size_t len, tv_result *r)
{
    memset(r, 0, sizeof(*r));
    if (len <= TEE_OPTEE_OFF_SIG ||
        len > TEE_OPTEE_OFF_SIG + TEE_OPTEE_SIG_MAX) {
        snprintf(r->why, sizeof(r->why), "レポートの長さが不正 (%zu)", len);
        return;
    }
    r->parsed = 1;
    memcpy(r->rd, report + TEE_OPTEE_OFF_RD, TEE_RD_LEN);
    r->signature = pss_verify(report, TEE_OPTEE_OFF_SIG,
                              report + TEE_OPTEE_OFF_SIG,
                              len - TEE_OPTEE_OFF_SIG);
    if (!r->signature)
        snprintf(r->why, sizeof(r->why), "PTA の署名(RSA-PSS)を検証できない");
    if (!have_ref) {
        r->measurement = -1; /* Reference Value が無い */
    } else {
        r->measurement =
            memcmp(report + TEE_OPTEE_OFF_DIGEST, ta_ref, 32) == 0;
        if (!r->measurement && !r->why[0])
            snprintf(r->why, sizeof(r->why),
                     "TA の digest が Reference Value と違う");
    }
}

void tv_print(const uint8_t *report, size_t len)
{
    if (len <= TEE_OPTEE_OFF_SIG)
        return;
    rp_info_hex("TA の digest: ", report + TEE_OPTEE_OFF_DIGEST, 32);
    rp_info("PTA の署名: %zu バイト", len - TEE_OPTEE_OFF_SIG);
}
