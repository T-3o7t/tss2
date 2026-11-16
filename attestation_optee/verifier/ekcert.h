/*
 * ekcert.h — Verifier 側: EK 証明書(X.509、DER)の検査。
 *
 * EK 証明書は TPM の製造元が EK の公開鍵に署名したもので、TPM の NV
 * (ECC P-256 なら 0x01C0000A)に入っている。これを製造元の CA で検証できれば、
 * EK が本物の TPM の中にあると言える。
 */
#ifndef EKCERT_H
#define EKCERT_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

/* DER を解析する。NV の後ろの詰め物は無視する。失敗時 NULL */
X509 *ek_cert_parse(const uint8_t *der, size_t len);

/* 証明書の公開鍵が ek と同じか。0=同じ */
int ek_cert_matches(X509 *cert, EVP_PKEY *ek, char *why, size_t wcap);

/* ca_files(PEM、中間 CA も可)と ca_dir(c_rehash 済みのディレクトリ)を
 * 信頼点にして証明書チェーンを検証する。ignore_critical が真なら、
 * OpenSSL が知らない critical 拡張を無視する。0=検証できた */
int ek_cert_verify(X509 *cert, const char *const *ca_files, int n_ca,
                   const char *ca_dir, int ignore_critical, char *why,
                   size_t wcap);

/* 発行者と有効期限を1行ずつ表示する */
void ek_cert_print(X509 *cert);

#endif
