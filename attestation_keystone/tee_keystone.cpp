/*
 * tee_keystone.cpp — tee_backend.h の Keystone 実装。
 *
 * respond のたびに enclave(eapp/tee_attest.c)を起動し、ocall で
 * tee_input を渡して、tag と report を受け取る(keystone_tee.h)。
 *
 * --tee DIR で、tee-attest-eapp・eyrie-rt・loader.bin のあるディレクトリを
 * 指定する(既定はカレントディレクトリ)。/dev/keystone_enclave が必要
 * (modprobe keystone-driver)。
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <sys/stat.h>

#include <edge_call.h>
#include <keystone.h>

extern "C" {
#include "keystone_tee.h"
#include "tee_backend.h"
}

#define EAPP_NAME "tee-attest-eapp"
#define FREEMEM_SIZE (1024 * 1024)
#define UNTRUSTED_SIZE (64 * 1024)

struct tee_ctx {
    std::string eapp, runtime, loader;
};

/* ocall のハンドラは関数ポインタなので、受け渡しは静的変数で行う */
static const tee_input *cur_in;
static keystone_result cur_res;
static int got_res;

static void print_wrapper(void *buffer)
{
    struct edge_call *ec = (struct edge_call *)buffer;
    uintptr_t args;
    size_t len;

    if (edge_call_args_ptr(ec, &args, &len) != 0) {
        ec->return_data.call_status = CALL_STATUS_BAD_OFFSET;
        return;
    }
    fprintf(stderr, "%.*s\n", (int)len, (const char *)args);
    ec->return_data.call_status = CALL_STATUS_OK;
}

static void get_input_wrapper(void *buffer)
{
    struct edge_call *ec = (struct edge_call *)buffer;

    /* setup_wrapped_ret が共有メモリへのコピーと edge_data の設定を行う */
    if (edge_call_setup_wrapped_ret(ec, (void *)cur_in, sizeof(*cur_in)))
        ec->return_data.call_status = CALL_STATUS_BAD_PTR;
    else
        ec->return_data.call_status = CALL_STATUS_OK;
}

static void put_result_wrapper(void *buffer)
{
    struct edge_call *ec = (struct edge_call *)buffer;
    uintptr_t args, data;
    size_t len;
    unsigned long ok = 0;

    if (edge_call_args_ptr(ec, &args, &len) != 0) {
        ec->return_data.call_status = CALL_STATUS_BAD_OFFSET;
        return;
    }
    if (len == sizeof(cur_res)) {
        memcpy(&cur_res, (const void *)args, sizeof(cur_res));
        got_res = 1;
        ok = 1;
    }
    data = edge_call_data_ptr();
    memcpy((void *)data, &ok, sizeof(ok));
    if (edge_call_setup_ret(ec, (void *)data, sizeof(ok)))
        ec->return_data.call_status = CALL_STATUS_BAD_PTR;
    else
        ec->return_data.call_status = CALL_STATUS_OK;
}

const char *tee_name(void)
{
    return "Keystone";
}

static int exists(const std::string &p)
{
    struct stat st;

    return stat(p.c_str(), &st) == 0;
}

int tee_open(tee_ctx **out, const char *arg, char *why, size_t wcap)
{
    std::string dir = arg ? arg : ".";
    tee_ctx *t = new tee_ctx;

    t->eapp = dir + "/" EAPP_NAME;
    t->runtime = dir + "/eyrie-rt";
    t->loader = dir + "/loader.bin";
    *out = nullptr;
    for (const std::string *p : {&t->eapp, &t->runtime, &t->loader}) {
        if (!exists(*p)) {
            snprintf(why, wcap, "%s が無い", p->c_str());
            delete t;
            return -1;
        }
    }
    if (!exists("/dev/keystone_enclave")) {
        snprintf(why, wcap,
                 "/dev/keystone_enclave が無い(modprobe keystone-driver)");
        delete t;
        return -1;
    }
    *out = t;
    return 0;
}

void tee_close(tee_ctx *t)
{
    delete t;
}

/* Verifier は SM のデバイス公開鍵(QEMU のテスト鍵)と、ビルド時に計算した
 * enclave の測定値を使うので、keys で渡すものは無い */
int tee_keys(tee_ctx *t, const char *out, char *why, size_t wcap)
{
    (void)t;
    (void)out;
    snprintf(why, wcap, "enclave %s を起動できる状態", EAPP_NAME);
    return 0;
}

int tee_respond(tee_ctx *t, const tee_input *in, uint8_t tag[TEE_TAG_LEN],
                uint8_t *report, size_t cap, size_t *rlen, char *why,
                size_t wcap)
{
    Keystone::Enclave enclave;
    Keystone::Params params;

    if (cap < KS_REPORT_LEN)
        return snprintf(why, wcap, "バッファが小さい"), -1;
    params.setFreeMemSize(FREEMEM_SIZE);
    params.setUntrustedSize(UNTRUSTED_SIZE);
    if (enclave.init(t->eapp.c_str(), t->runtime.c_str(), t->loader.c_str(),
                     params) != Keystone::Error::Success)
        return snprintf(why, wcap, "enclave を初期化できない"), -1;
    enclave.registerOcallDispatch(incoming_call_dispatch);
    register_call(OCALL_PRINT, print_wrapper);
    register_call(OCALL_GET_INPUT, get_input_wrapper);
    register_call(OCALL_PUT_RESULT, put_result_wrapper);
    edge_call_init_internals((uintptr_t)enclave.getSharedBuffer(),
                             enclave.getSharedBufferSize());

    cur_in = in;
    got_res = 0;
    enclave.run();
    cur_in = nullptr;
    if (!got_res)
        return snprintf(why, wcap, "enclave が結果を返さなかった"), -1;
    memcpy(tag, cur_res.tag, TEE_TAG_LEN);
    memcpy(report, cur_res.report, KS_REPORT_LEN);
    *rlen = KS_REPORT_LEN;
    snprintf(why, wcap, "SM の署名付き report %d バイト", KS_REPORT_LEN);
    return 0;
}
