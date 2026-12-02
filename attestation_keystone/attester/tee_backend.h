/*
 * tee_backend.h — Attester が TEE を使うための口。TEE ごとに実装する
 * (このディレクトリでは tee_keystone.cpp)。
 */
#ifndef TEE_BACKEND_H
#define TEE_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include "tee.h"

typedef struct tee_ctx tee_ctx;

/* TEE の名前(表示用) */
const char *tee_name(void);

/* TEE を使えるようにする。arg は --tee の値(NULL 可)。0=成功 */
int tee_open(tee_ctx **t, const char *arg, char *why, size_t wcap);
void tee_close(tee_ctx *t);

/* keys のとき: Verifier がレポートを検証するのに使う公開情報を out に書く。
 * 書くものが無い TEE では何もしない。0=成功 */
int tee_keys(tee_ctx *t, const char *out, char *why, size_t wcap);

/* respond のとき: in を TEE に渡し、tag とレポートを受け取る。0=成功 */
int tee_respond(tee_ctx *t, const tee_input *in, uint8_t tag[TEE_TAG_LEN],
                uint8_t *report, size_t cap, size_t *rlen, char *why,
                size_t wcap);

#endif
