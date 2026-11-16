/*
 * tv_keystone.c — tee_verify.h の Keystone 実装。
 *
 * report(keystone_tee.h)を次の順に確かめる。
 *   1. report の dev_public_key が、challenge で指定した SM のデバイス公開鍵
 *      (--sm-pubkey。QEMU では keystone の sdk/include/verifier/test_dev_key.h
 *      にあるテスト鍵)と一致する
 *   2. dev 鍵で SM の署名を、SM 鍵で enclave の署名を検証する
 *      (SHA3-512 を使う Ed25519 の変種なので、OpenSSL ではなく
 *      third_party/keystone-crypto を使う)
 *   3. enclave の測定値(SHA3-512)が、ビルド時に tools/measure_keystone で
 *      計算した値(--enclave-ref)と一致する
 * rd は report の data(data_len = 32)から取り出す。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ed25519/ed25519.h"

#include "keystone_tee.h"
#include "report.h"
#include "tee_verify.h"
#include "xfer.h"

#define F_SM_PUB "sm_pubkey.bin"
#define F_REF    "enclave.ref"

static const char *opt_sm_pub, *opt_ref;
static uint8_t sm_pub[KS_PUBKEY_LEN], encl_ref[KS_MDSIZE];
static int have_ref;

int tv_parse_opt(const char *opt, const char *val)
{
    if (!strcmp(opt, "--sm-pubkey"))
        opt_sm_pub = val;
    else if (!strcmp(opt, "--enclave-ref"))
        opt_ref = val;
    else
        return 0;
    return 1;
}

const char *tv_usage(void)
{
    return "       (challenge) --sm-pubkey FILE    SM のデバイス公開鍵(build/sm-pubkey.hex)\n"
           "                   --enclave-ref FILE  enclave の測定値(build/enclave.refv)\n";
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

/* 16進のファイル(空白・改行は無視)を、ちょうど n バイトとして読む */
static int read_hex(const char *path, uint8_t *out, size_t n)
{
    uint8_t *p;
    size_t len, i, k = 0;
    int hi = -1;

    if (xf_read_path(path, &p, &len) < 0)
        return -1;
    for (i = 0; i < len; i++) {
        int v;

        if (p[i] == ' ' || p[i] == '\n' || p[i] == '\r' || p[i] == '\t')
            continue;
        v = hexval(p[i]);
        if (v < 0 || k >= n) {
            free(p);
            return -1;
        }
        if (hi < 0) {
            hi = v;
        } else {
            out[k++] = (uint8_t)(hi << 4 | v);
            hi = -1;
        }
    }
    free(p);
    return (k == n && hi < 0) ? 0 : -1;
}

int tv_challenge(const char *keys, const char *state)
{
    int ok;

    (void)keys; /* Keystone では Attester から受け取る公開情報は無い */
    rp_group("T TEE の検証に使うもの");
    ok = rp_check("T0", "SM のデバイス公開鍵を読める",
                  opt_sm_pub && read_hex(opt_sm_pub, sm_pub, KS_PUBKEY_LEN) == 0,
                  "%s", opt_sm_pub ? "32 バイトの16進として読めない"
                                   : "--sm-pubkey が無い");
    if (ok)
        rp_info_hex("SM のデバイス公開鍵: ", sm_pub, KS_PUBKEY_LEN);
    if (!opt_ref) {
        rp_info("--enclave-ref が無いので、T3(enclave の測定値)は verify で SKIP になる");
        have_ref = 0;
    } else if (read_hex(opt_ref, encl_ref, KS_MDSIZE) < 0) {
        fprintf(stderr, "%s を 64 バイトの16進として読めない\n", opt_ref);
        ok = 0;
    } else {
        rp_info_hex("enclave の Reference Value: ", encl_ref, KS_MDSIZE);
        have_ref = 1;
    }
    if (ok && (xf_write(state, F_SM_PUB, sm_pub, KS_PUBKEY_LEN) < 0 ||
               (have_ref && xf_write(state, F_REF, encl_ref, KS_MDSIZE) < 0)))
        ok = 0;
    return ok ? 0 : -1;
}

int tv_load(const char *state, char *why, size_t wcap)
{
    if (xf_read_exact(state, F_SM_PUB, sm_pub, KS_PUBKEY_LEN) < 0)
        return snprintf(why, wcap, "%s/ に SM のデバイス公開鍵が無い", state),
               -1;
    have_ref = xf_read_exact(state, F_REF, encl_ref, KS_MDSIZE) == 0;
    return 0;
}

size_t tv_rd_offset(void)
{
    return KS_OFF_DATA;
}

static uint64_t data_len_of(const uint8_t *r)
{
    uint64_t v = 0;
    int i;

    for (i = 0; i < 8; i++)
        v |= (uint64_t)r[KS_OFF_DATA_LEN + i] << (8 * i);
    return v;
}

void tv_appraise(const uint8_t *r, size_t len, tv_result *res)
{
    uint64_t dlen;

    memset(res, 0, sizeof(*res));
    if (len != KS_REPORT_LEN) {
        snprintf(res->why, sizeof(res->why), "report が %d バイトでない (%zu)",
                 KS_REPORT_LEN, len);
        return;
    }
    dlen = data_len_of(r);
    if (dlen != TEE_RD_LEN) {
        snprintf(res->why, sizeof(res->why), "data_len が %d でない (%llu)",
                 TEE_RD_LEN, (unsigned long long)dlen);
        return;
    }
    res->parsed = 1;
    memcpy(res->rd, r + KS_OFF_DATA, TEE_RD_LEN);

    if (memcmp(r + KS_OFF_DEV_PUBKEY, sm_pub, KS_PUBKEY_LEN) != 0)
        snprintf(res->why, sizeof(res->why),
                 "report の dev_public_key が指定の SM の鍵と違う");
    else if (ed25519_verify(r + KS_OFF_SM_SIG, r + KS_OFF_SM_HASH,
                            KS_MDSIZE + KS_PUBKEY_LEN, sm_pub) != 1)
        snprintf(res->why, sizeof(res->why),
                 "SM の署名(dev 鍵による)を検証できない");
    else if (ed25519_verify(r + KS_OFF_ENCL_SIG, r, KS_MDSIZE + 8 + dlen,
                            r + KS_OFF_SM_PUBKEY) != 1)
        snprintf(res->why, sizeof(res->why),
                 "enclave の署名(SM 鍵による)を検証できない");
    else
        res->signature = 1;

    if (!have_ref) {
        res->measurement = -1;
    } else {
        res->measurement =
            memcmp(r + KS_OFF_ENCL_HASH, encl_ref, KS_MDSIZE) == 0;
        if (!res->measurement && !res->why[0])
            snprintf(res->why, sizeof(res->why),
                     "enclave の測定値が Reference Value と違う");
    }
}

void tv_print(const uint8_t *r, size_t len)
{
    if (len != KS_REPORT_LEN)
        return;
    rp_info_hex("enclave の測定値: ", r + KS_OFF_ENCL_HASH, 32);
    rp_info_hex("SM の測定値    : ", r + KS_OFF_SM_HASH, 32);
    rp_info("(どちらも SHA3-512 の先頭 32 バイトだけを表示)");
}
