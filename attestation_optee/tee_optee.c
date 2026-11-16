/*
 * tee_optee.c — tee_backend.h の OP-TEE 実装(libteec で tss2-attest TA を呼ぶ)。
 *
 * TA は /lib/optee_armtz/<UUID>.ta に置いておく。tee-supplicant が
 * 動いている必要がある。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tee_client_api.h>

#include "tee_attest_ta.h"
#include "tee_backend.h"
#include "xfer.h"

struct tee_ctx {
    TEEC_Context ctx;
    TEEC_Session sess;
    int have_ctx, have_sess;
};

const char *tee_name(void)
{
    return "OP-TEE";
}

int tee_open(tee_ctx **out, const char *arg, char *why, size_t wcap)
{
    TEEC_UUID uuid = TEE_ATTEST_TA_UUID;
    uint32_t origin = 0;
    TEEC_Result res;
    tee_ctx *t;

    (void)arg;
    *out = NULL;
    t = calloc(1, sizeof(*t));
    if (!t)
        return snprintf(why, wcap, "メモリ不足"), -1;
    res = TEEC_InitializeContext(NULL, &t->ctx);
    if (res != TEEC_SUCCESS) {
        snprintf(why, wcap, "TEEC_InitializeContext: 0x%08x(/dev/tee0 は?)",
                 res);
        free(t);
        return -1;
    }
    t->have_ctx = 1;
    res = TEEC_OpenSession(&t->ctx, &t->sess, &uuid, TEEC_LOGIN_PUBLIC, NULL,
                           NULL, &origin);
    if (res != TEEC_SUCCESS) {
        snprintf(why, wcap,
                 "TA %s を開けない: 0x%08x (origin %u)。"
                 "/lib/optee_armtz/ に TA があるか、tee-supplicant が"
                 "動いているかを確かめる",
                 TEE_ATTEST_TA_UUID_STR, res, origin);
        tee_close(t);
        return -1;
    }
    t->have_sess = 1;
    *out = t;
    return 0;
}

void tee_close(tee_ctx *t)
{
    if (!t)
        return;
    if (t->have_sess)
        TEEC_CloseSession(&t->sess);
    if (t->have_ctx)
        TEEC_FinalizeContext(&t->ctx);
    free(t);
}

/* PTA の公開鍵(e、n)を keys/ に書く。初回は PTA が鍵を作るので時間がかかる */
int tee_keys(tee_ctx *t, const char *out, char *why, size_t wcap)
{
    uint8_t e[16], n[TEE_OPTEE_SIG_MAX];
    TEEC_Operation op;
    uint32_t origin = 0;
    TEEC_Result res;

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE,
                                     TEEC_NONE);
    op.params[0].tmpref.buffer = e;
    op.params[0].tmpref.size = sizeof(e);
    op.params[1].tmpref.buffer = n;
    op.params[1].tmpref.size = sizeof(n);
    res = TEEC_InvokeCommand(&t->sess, TEE_ATTEST_CMD_GET_PUBKEY, &op,
                             &origin);
    if (res != TEEC_SUCCESS)
        return snprintf(why, wcap, "GET_PUBKEY: 0x%08x (origin %u)", res,
                        origin),
               -1;
    if (xf_write(out, TEE_F_PTA_E, e, op.params[0].tmpref.size) < 0 ||
        xf_write(out, TEE_F_PTA_N, n, op.params[1].tmpref.size) < 0)
        return snprintf(why, wcap, "書き込めない"), -1;
    snprintf(why, wcap, "attestation PTA の公開鍵: RSA-%zu",
             op.params[1].tmpref.size * 8);
    return 0;
}

int tee_respond(tee_ctx *t, const tee_input *in, uint8_t tag[TEE_TAG_LEN],
                uint8_t *report, size_t cap, size_t *rlen, char *why,
                size_t wcap)
{
    TEEC_Operation op;
    uint32_t origin = 0;
    TEEC_Result res;

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT,
                                     TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)in;
    op.params[0].tmpref.size = sizeof(*in);
    op.params[1].tmpref.buffer = tag;
    op.params[1].tmpref.size = TEE_TAG_LEN;
    op.params[2].tmpref.buffer = report;
    op.params[2].tmpref.size = cap;
    res = TEEC_InvokeCommand(&t->sess, TEE_ATTEST_CMD_RESPOND, &op, &origin);
    if (res != TEEC_SUCCESS)
        return snprintf(why, wcap, "RESPOND: 0x%08x (origin %u)", res, origin),
               -1;
    if (op.params[1].tmpref.size != TEE_TAG_LEN ||
        op.params[2].tmpref.size <= TEE_OPTEE_OFF_SIG)
        return snprintf(why, wcap, "TA の応答の長さが不正"), -1;
    *rlen = op.params[2].tmpref.size;
    snprintf(why, wcap, "レポート %zu バイト(rd・TA の digest・PTA の署名)",
             *rlen);
    return 0;
}
