/*
 * sha256.h — 依存の無い SHA-256 と HMAC-SHA256。
 *
 * Attester(QEMU ゲスト、OpenSSL を使わない)と Keystone の enclave
 * (libc が無い)で使う。Verifier は独立に OpenSSL で計算する。
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_LEN 32

typedef struct {
    uint32_t h[8];
    uint64_t len;      /* これまでのバイト数 */
    uint8_t buf[64];
    size_t n;          /* buf にたまっているバイト数 */
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *p, size_t n);
void sha256_final(sha256_ctx *c, uint8_t out[SHA256_LEN]);
void sha256(const void *p, size_t n, uint8_t out[SHA256_LEN]);

/* HMAC-SHA256(鍵は 64 バイト以下) */
typedef struct {
    sha256_ctx inner;
    uint8_t okey[64];
} hmac_sha256_ctx;

void hmac_sha256_init(hmac_sha256_ctx *c, const uint8_t *key, size_t klen);
void hmac_sha256_update(hmac_sha256_ctx *c, const void *p, size_t n);
void hmac_sha256_final(hmac_sha256_ctx *c, uint8_t out[SHA256_LEN]);

#endif
