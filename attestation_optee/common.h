/*
 * common.h — Attester と Verifier で共有する定数と、Quote の対象 PCR。
 * OpenSSL を使わないので、QEMU ゲストの Attester にもリンクできる。
 */
#ifndef COMMON_H
#define COMMON_H

#include <tss2/tss2_tpm2_types.h>

#include "attester.h"

#define NONCE_LEN ATT_NONCE_LEN
#define CRED_LEN  32

/* sha256 バンクの PCR0〜7 と PCR16 */
void make_selection(TPML_PCR_SELECTION *sel);

#endif
