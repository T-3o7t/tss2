/*
 * tee_attest_ta.c — tss2-attest TA(OP-TEE)。
 *
 * 通常世界の attester から、ActivateCredential で取り出した secret S、
 * Verifier の nonce_T、AK の Name を受け取る(tee.h)。
 *   tag = HMAC-SHA256(S, TEE_TAG_LABEL ‖ nonce_T ‖ AKName)
 *   rd  = SHA-256(TEE_RD_LABEL ‖ nonce_T ‖ AKName ‖ tag)
 * を計算し、rd を nonce として attestation PTA の
 * PTA_ATTESTATION_GET_TA_SHDR_DIGEST を呼ぶ。PTA は、この TA の署名付き
 * ヘッダの digest と、SHA-256(rd ‖ digest) への RSA-PSS 署名を返す。
 *
 * 通常世界から来た共有メモリは、使う前に TA 内の変数にコピーする。
 */
#include <string.h>

#include <pta_attestation.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>

#include <tee.h>
#include <tee_attest_ta.h>

static TEE_Result pta_open(TEE_TASessionHandle *sess)
{
    TEE_UUID uuid = PTA_ATTESTATION_UUID;
    uint32_t origin = 0;

    return TEE_OpenTASession(&uuid, TEE_TIMEOUT_INFINITE, 0, NULL, sess,
                             &origin);
}

/* ---- 計算(GP の暗号 API) ---- */

static TEE_Result calc_tag(const tee_input *in, uint8_t tag[TEE_TAG_LEN])
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    size_t len = TEE_TAG_LEN;
    TEE_Result res;

    res = TEE_AllocateOperation(&op, TEE_ALG_HMAC_SHA256, TEE_MODE_MAC,
                                TEE_SECRET_LEN * 8);
    if (res != TEE_SUCCESS)
        return res;
    res = TEE_AllocateTransientObject(TEE_TYPE_HMAC_SHA256,
                                      TEE_SECRET_LEN * 8, &key);
    if (res != TEE_SUCCESS)
        goto out;
    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, (void *)in->secret,
                         TEE_SECRET_LEN);
    res = TEE_PopulateTransientObject(key, &attr, 1);
    if (res != TEE_SUCCESS)
        goto out;
    res = TEE_SetOperationKey(op, key);
    if (res != TEE_SUCCESS)
        goto out;
    TEE_MACInit(op, NULL, 0);
    TEE_MACUpdate(op, TEE_TAG_LABEL, sizeof(TEE_TAG_LABEL) - 1);
    TEE_MACUpdate(op, in->nonce, TEE_NONCE_LEN);
    TEE_MACUpdate(op, in->name, in->name_len);
    res = TEE_MACComputeFinal(op, NULL, 0, tag, &len);
    if (res == TEE_SUCCESS && len != TEE_TAG_LEN)
        res = TEE_ERROR_GENERIC;
out:
    if (key != TEE_HANDLE_NULL)
        TEE_FreeTransientObject(key);
    TEE_FreeOperation(op);
    return res;
}

static TEE_Result calc_rd(const tee_input *in, const uint8_t tag[TEE_TAG_LEN],
                          uint8_t rd[TEE_RD_LEN])
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    size_t len = TEE_RD_LEN;
    TEE_Result res;

    res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (res != TEE_SUCCESS)
        return res;
    TEE_DigestUpdate(op, TEE_RD_LABEL, sizeof(TEE_RD_LABEL) - 1);
    TEE_DigestUpdate(op, in->nonce, TEE_NONCE_LEN);
    TEE_DigestUpdate(op, in->name, in->name_len);
    res = TEE_DigestDoFinal(op, tag, TEE_TAG_LEN, rd, &len);
    if (res == TEE_SUCCESS && len != TEE_RD_LEN)
        res = TEE_ERROR_GENERIC;
    TEE_FreeOperation(op);
    return res;
}

/* ---- PTA ---- */

/* rd を nonce として渡し、[digest(32) | sig] を out に受け取る */
static TEE_Result pta_shdr_digest(const uint8_t rd[TEE_RD_LEN], uint8_t *out,
                                  size_t *out_len)
{
    TEE_TASessionHandle sess = TEE_HANDLE_NULL;
    TEE_UUID self = TEE_ATTEST_TA_UUID;
    TEE_Param p[TEE_NUM_PARAMS];
    uint32_t pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                  TEE_PARAM_TYPE_MEMREF_INPUT,
                                  TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_NONE);
    uint32_t origin = 0;
    TEE_Result res;

    res = pta_open(&sess);
    if (res != TEE_SUCCESS)
        return res;
    memset(p, 0, sizeof(p));
    p[0].memref.buffer = &self;
    p[0].memref.size = sizeof(self);
    p[1].memref.buffer = (void *)rd;
    p[1].memref.size = TEE_RD_LEN;
    p[2].memref.buffer = out;
    p[2].memref.size = *out_len;
    res = TEE_InvokeTACommand(sess, TEE_TIMEOUT_INFINITE,
                              PTA_ATTESTATION_GET_TA_SHDR_DIGEST, pt, p,
                              &origin);
    *out_len = p[2].memref.size;
    TEE_CloseTASession(sess);
    return res;
}

/* ---- コマンド ---- */

static TEE_Result cmd_respond(uint32_t ptypes, TEE_Param params[TEE_NUM_PARAMS])
{
    static uint8_t pta_out[32 + TEE_OPTEE_SIG_MAX];
    size_t pta_len = sizeof(pta_out);
    tee_input in;
    uint8_t tag[TEE_TAG_LEN], rd[TEE_RD_LEN];
    TEE_Result res;

    if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                                  TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;
    if (params[0].memref.size != sizeof(in))
        return TEE_ERROR_BAD_PARAMETERS;
    memcpy(&in, params[0].memref.buffer, sizeof(in)); /* TOCTOU 対策 */
    if (in.name_len > TEE_NAME_MAX)
        return TEE_ERROR_BAD_PARAMETERS;
    if (params[1].memref.size < TEE_TAG_LEN) {
        params[1].memref.size = TEE_TAG_LEN;
        return TEE_ERROR_SHORT_BUFFER;
    }

    res = calc_tag(&in, tag);
    if (res == TEE_SUCCESS)
        res = calc_rd(&in, tag, rd);
    TEE_MemFill(&in, 0, sizeof(in)); /* S を残さない */
    if (res != TEE_SUCCESS) {
        EMSG("tag/rd computation failed: 0x%x", res);
        return res;
    }

    res = pta_shdr_digest(rd, pta_out, &pta_len);
    if (res != TEE_SUCCESS || pta_len <= 32) {
        EMSG("attestation PTA failed: 0x%x (len %zu)", res, pta_len);
        return res != TEE_SUCCESS ? res : TEE_ERROR_GENERIC;
    }
    if (params[2].memref.size < TEE_RD_LEN + pta_len) {
        params[2].memref.size = TEE_RD_LEN + pta_len;
        return TEE_ERROR_SHORT_BUFFER;
    }
    memcpy(params[1].memref.buffer, tag, TEE_TAG_LEN);
    params[1].memref.size = TEE_TAG_LEN;
    memcpy((uint8_t *)params[2].memref.buffer + TEE_OPTEE_OFF_RD, rd,
           TEE_RD_LEN);
    memcpy((uint8_t *)params[2].memref.buffer + TEE_OPTEE_OFF_DIGEST, pta_out,
           pta_len);
    params[2].memref.size = TEE_RD_LEN + pta_len;
    return TEE_SUCCESS;
}

static TEE_Result cmd_get_pubkey(uint32_t ptypes,
                                 TEE_Param params[TEE_NUM_PARAMS])
{
    TEE_TASessionHandle sess = TEE_HANDLE_NULL;
    TEE_Param p[TEE_NUM_PARAMS];
    uint32_t pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_VALUE_OUTPUT,
                                  TEE_PARAM_TYPE_NONE);
    uint32_t origin = 0;
    TEE_Result res;

    if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_MEMREF_OUTPUT,
                                  TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;
    res = pta_open(&sess);
    if (res != TEE_SUCCESS)
        return res;
    memset(p, 0, sizeof(p));
    p[0].memref.buffer = params[0].memref.buffer;
    p[0].memref.size = params[0].memref.size;
    p[1].memref.buffer = params[1].memref.buffer;
    p[1].memref.size = params[1].memref.size;
    res = TEE_InvokeTACommand(sess, TEE_TIMEOUT_INFINITE,
                              PTA_ATTESTATION_GET_PUBKEY, pt, p, &origin);
    params[0].memref.size = p[0].memref.size;
    params[1].memref.size = p[1].memref.size;
    TEE_CloseTASession(sess);
    return res;
}

TEE_Result TA_CreateEntryPoint(void)
{
    return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t ptypes,
                                    TEE_Param params[TEE_NUM_PARAMS],
                                    void **sess_ctx)
{
    (void)ptypes;
    (void)params;
    (void)sess_ctx;
    return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess_ctx)
{
    (void)sess_ctx;
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx, uint32_t cmd_id,
                                      uint32_t ptypes,
                                      TEE_Param params[TEE_NUM_PARAMS])
{
    (void)sess_ctx;
    switch (cmd_id) {
    case TEE_ATTEST_CMD_RESPOND:
        return cmd_respond(ptypes, params);
    case TEE_ATTEST_CMD_GET_PUBKEY:
        return cmd_get_pubkey(ptypes, params);
    default:
        return TEE_ERROR_NOT_SUPPORTED;
    }
}
