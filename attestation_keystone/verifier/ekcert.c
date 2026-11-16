/*
 * ekcert.c — EK 証明書の検査。ekcert.h を参照。
 */
#include <stdio.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/x509_vfy.h>

#include "ekcert.h"
#include "report.h"

#define WHY(...) snprintf(why, wcap, __VA_ARGS__)

X509 *ek_cert_parse(const uint8_t *der, size_t len)
{
    const unsigned char *p = der;

    return d2i_X509(NULL, &p, (long)len);
}

int ek_cert_matches(X509 *cert, EVP_PKEY *ek, char *why, size_t wcap)
{
    EVP_PKEY *pub = X509_get0_pubkey(cert);

    if (!pub)
        return WHY("証明書から公開鍵を取り出せない"), -1;
    if (EVP_PKEY_eq(pub, ek) != 1)
        return WHY("証明書の公開鍵が EK と違う"), -1;
    return 0;
}

int ek_cert_verify(X509 *cert, const char *const *ca_files, int n_ca,
                   const char *ca_dir, int ignore_critical, char *why,
                   size_t wcap)
{
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int i, ok = 0;

    if (!store || !ctx) {
        WHY("メモリ不足");
        goto out;
    }
    for (i = 0; i < n_ca; i++) {
        if (X509_STORE_load_file(store, ca_files[i]) != 1) {
            WHY("CA を読めない: %s", ca_files[i]);
            goto out;
        }
    }
    if (ca_dir && X509_STORE_load_path(store, ca_dir) != 1) {
        WHY("CA ディレクトリを読めない: %s", ca_dir);
        goto out;
    }
    if (ignore_critical)
        X509_STORE_set_flags(store, X509_V_FLAG_IGNORE_CRITICAL);
    if (X509_STORE_CTX_init(ctx, store, cert, NULL) != 1) {
        WHY("検証を始められない");
        goto out;
    }
    if (X509_verify_cert(ctx) == 1) {
        ok = 1;
    } else {
        int err = X509_STORE_CTX_get_error(ctx);

        WHY("%s (depth %d)", X509_verify_cert_error_string(err),
            X509_STORE_CTX_get_error_depth(ctx));
    }
out:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    ERR_clear_error();
    return ok ? 0 : -1;
}

void ek_cert_print(X509 *cert)
{
    char issuer[256];
    BIO *b = BIO_new(BIO_s_mem());
    char tbuf[64];
    int n;

    X509_NAME_oneline(X509_get_issuer_name(cert), issuer, sizeof(issuer));
    rp_info("発行者: %s", issuer);
    if (b && ASN1_TIME_print(b, X509_get0_notAfter(cert)) == 1 &&
        (n = BIO_read(b, tbuf, sizeof(tbuf) - 1)) > 0) {
        tbuf[n] = 0;
        rp_info("有効期限: %s", tbuf);
    }
    BIO_free(b);
}
