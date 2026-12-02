/*
 * tee_attest.c — tss2-attest の enclave(Keystone の eapp)。
 *
 * host(attester)から、ActivateCredential で取り出した secret S、
 * Verifier の nonce_T、AK の Name を受け取る(tee.h)。
 *   tag = HMAC-SHA256(S, TEE_TAG_LABEL ‖ nonce_T ‖ AKName)
 *   rd  = SHA-256(TEE_RD_LABEL ‖ nonce_T ‖ AKName ‖ tag)
 * を計算し、rd を data にして attest_enclave で report を作る。SM が
 * enclave の測定値と data に署名する(keystone_tee.h)。
 *
 * host は信頼しないので、共有メモリの内容は enclave 内にコピーしてから使う。
 * libc は無いので、SHA-256 と HMAC は sha256.c を使う。
 */
#include "eapp_utils.h"
#include "edge_common.h"
#include "string.h"
#include "syscall.h"

#include "keystone_tee.h"
#include "sha256.h"

static tee_input in;
static keystone_result res;

static void print(const char *s)
{
    ocall(OCALL_PRINT, (void *)s, strlen((char *)s) + 1, 0, 0);
}

int main(void)
{
    struct edge_data ret;
    hmac_sha256_ctx h;
    sha256_ctx c;
    uint8_t rd[TEE_RD_LEN];
    unsigned long dummy;

    ret.offset = 0;
    ret.size = 0;
    ocall(OCALL_GET_INPUT, 0, 0, &ret, sizeof(ret));
    if (ret.size != sizeof(in)) {
        print("enclave: 入力の長さが不正");
        EAPP_RETURN(1);
    }
    copy_from_shared(&in, ret.offset, sizeof(in));
    if (in.name_len > TEE_NAME_MAX) {
        print("enclave: AK の Name が長すぎる");
        EAPP_RETURN(1);
    }

    hmac_sha256_init(&h, in.secret, TEE_SECRET_LEN);
    hmac_sha256_update(&h, TEE_TAG_LABEL, sizeof(TEE_TAG_LABEL) - 1);
    hmac_sha256_update(&h, in.nonce, TEE_NONCE_LEN);
    hmac_sha256_update(&h, in.name, in.name_len);
    hmac_sha256_final(&h, res.tag);

    sha256_init(&c);
    sha256_update(&c, TEE_RD_LABEL, sizeof(TEE_RD_LABEL) - 1);
    sha256_update(&c, in.nonce, TEE_NONCE_LEN);
    sha256_update(&c, in.name, in.name_len);
    sha256_update(&c, res.tag, TEE_TAG_LEN);
    sha256_final(&c, rd);
    memset(&in, 0, sizeof(in)); /* S を残さない */
    memset(&h, 0, sizeof(h));

    memset(res.report, 0, sizeof(res.report));
    if (attest_enclave(res.report, rd, TEE_RD_LEN) != 0) {
        print("enclave: attest_enclave に失敗");
        EAPP_RETURN(1);
    }
    ocall(OCALL_PUT_RESULT, &res, sizeof(res), &dummy, sizeof(dummy));
    EAPP_RETURN(0);
}
