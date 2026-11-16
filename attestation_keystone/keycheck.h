/*
 * keycheck.h — EK・AK の公開鍵が、このプログラムの前提を満たすかの検査。
 *
 * TPM の構造体を見るだけで OpenSSL を使わないので、Attester(QEMU ゲスト)と
 * Verifier の両方で使う。
 */
#ifndef KEYCHECK_H
#define KEYCHECK_H

#include <stddef.h>

#include <tss2/tss2_tpm2_types.h>

/* EK 公開鍵が MakeCredential の前提(ECC P-256、nameAlg=SHA-256、
 * AES-128-CFB、restricted decrypt)を満たすか。0=満たす(違えば why へ) */
int vf_check_ek(const TPM2B_PUBLIC *ek, char *why, size_t wcap);

/* AK 公開鍵が Quote 用の鍵の属性(restricted 署名、fixedTPM、fixedParent、
 * sensitiveDataOrigin、ECC P-256 / ECDSA-SHA256)を持つか。0=持つ */
int vf_check_ak(const TPM2B_PUBLIC *ak, char *why, size_t wcap);

#endif
