/*
 * xfer.h — Attester と Verifier の間で受け渡すファイルの読み書き。
 *
 * 受け渡しはディレクトリ単位で行い(scp などで運ぶ)、TPM の構造体は
 * tss2-mu でマーシャルした形(TPM のワイヤ形式)で1構造体1ファイルに置く。
 * アーキテクチャ(P550 の RISC-V と x86 など)が違っても同じ形になる。
 */
#ifndef XFER_H
#define XFER_H

#include <stddef.h>
#include <stdint.h>

#include <tss2/tss2_tpm2_types.h>

#include "attester.h"

/* dir が無ければ作る。0=成功 */
int xf_mkdir(const char *dir);

/* dir/name が存在するか */
int xf_exists(const char *dir, const char *name);

int xf_write(const char *dir, const char *name, const void *p, size_t n);

/* ファイル全体を malloc した領域に読む(*p は呼び出し側が free)。
 * sysfs のようにサイズが 0 と報告されるファイルも EOF まで読む。0=成功 */
int xf_read_path(const char *path, uint8_t **p, size_t *n);
int xf_read(const char *dir, const char *name, uint8_t **p, size_t *n);

/* ちょうど n バイトのファイルを読む(nonce など)。0=成功 */
int xf_read_exact(const char *dir, const char *name, void *p, size_t n);

/* TSS2_RC を 16進のテキストで */
int xf_write_rc(const char *dir, const char *name, TSS2_RC rc);
int xf_read_rc(const char *dir, const char *name, TSS2_RC *rc);

/* PCR 値: have[24] ∥ value[24][32] をそのまま */
int xf_write_pcrs(const char *dir, const char *name, const pcr_values *v);
int xf_read_pcrs(const char *dir, const char *name, pcr_values *v);

/* TPM 構造体(マーシャル形式) */
#define XF_DECLARE(T)                                                     \
    int xf_write_##T(const char *dir, const char *name, const T *v);     \
    int xf_read_##T(const char *dir, const char *name, T *v);

XF_DECLARE(TPM2B_PUBLIC)
XF_DECLARE(TPM2B_NAME)
XF_DECLARE(TPM2B_DIGEST)
XF_DECLARE(TPM2B_ID_OBJECT)
XF_DECLARE(TPM2B_ENCRYPTED_SECRET)
XF_DECLARE(TPM2B_ATTEST)
XF_DECLARE(TPMT_SIGNATURE)

#undef XF_DECLARE

#endif
