/*
 * att_main.c — QEMU ゲストで動かす Attester(TPM と TEE を使う)。
 *
 *   attester probe              TPM にある永続鍵・NV と、TEE を使えるかを表示する
 *   attester keys OUT           EK・AK を用意し、公開鍵と EK 証明書、TEE の検証用の
 *                               公開情報を OUT に書く
 *   attester respond CHAL OUT   Verifier の challenge(CHAL)に答え、OUT に書く
 *
 * respond では、ActivateCredential で取り出した secret を TEE に渡し、
 * TEE のレポートを受け取る。SHA-256(レポート)を PCR16 に記録して Quote
 * することで、TEE のレポートを TPM の Quote に束縛する(tee.h)。
 *
 * OpenSSL は使わない(ゲストの OpenSSL の版に依存しないため)。
 *
 * 鍵の選び方(probe・keys・respond で同じ):
 *   EK  --ek-handle(既定 0x81010002)に ECC P-256 の EK があればそれを使う。
 *       無ければ L-2 テンプレートで primary key として作る。
 *   AK  --ak-handle を指定したら、その永続鍵を使う(無ければ作る)。
 *       指定が無ければ primary key として作る。
 * primary key は同じ TPM では毎回同じ鍵になるので、keys と respond で
 * 作り直しても同じ AK になる。TPM に書き込むのは --persist のときだけ。
 *
 * respond は PCR16 をリセットする(../attestation の attest_flow と同じ)。
 *
 * オプション: --tcti STR、--ek-handle H、--ak-handle H、--persist、
 *             --eventlog PATH(既定 /sys/kernel/security/tpm0/binary_bios_measurements)、
 *             --tee ARG(TEE ごとの指定。tee_backend.h)
 * 終了コード: 0=全項目合格、1=不合格あり、2=引数の誤り・準備の失敗
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attester.h"
#include "common.h"
#include "keycheck.h"
#include "report.h"
#include "sha256.h"
#include "tee_backend.h"
#include "xfer.h"

#define DEFAULT_EVENTLOG "/sys/kernel/security/tpm0/binary_bios_measurements"
#define MAX_HANDLES 64

typedef struct {
    const char *tcti;
    TPM2_HANDLE ek_handle;
    TPM2_HANDLE ak_handle; /* 0 = 指定なし */
    int persist;
    const char *eventlog;
    const char *tee;
} options;

/* challenge に入っている credential の種類(vf_main.c と同じ並び) */
static const char *const cred_kinds[] = {"ok", "badname", "badhmac", "badek"};

/* ---- 表示 ---- */

static const char *key_type(const TPMT_PUBLIC *p, char *buf, size_t n)
{
    if (p->type == TPM2_ALG_RSA) {
        snprintf(buf, n, "RSA-%u", p->parameters.rsaDetail.keyBits);
    } else if (p->type == TPM2_ALG_ECC) {
        switch (p->parameters.eccDetail.curveID) {
        case TPM2_ECC_NIST_P256: snprintf(buf, n, "ECC P-256"); break;
        case TPM2_ECC_NIST_P384: snprintf(buf, n, "ECC P-384"); break;
        default:
            snprintf(buf, n, "ECC curve 0x%04x",
                     p->parameters.eccDetail.curveID);
        }
    } else {
        snprintf(buf, n, "type 0x%04x", p->type);
    }
    return buf;
}

static const char *attr_str(TPMA_OBJECT a, char *buf, size_t n)
{
    static const struct {
        TPMA_OBJECT bit;
        const char *name;
    } t[] = {
        {TPMA_OBJECT_RESTRICTED, "restricted"},
        {TPMA_OBJECT_SIGN_ENCRYPT, "sign"},
        {TPMA_OBJECT_DECRYPT, "decrypt"},
        {TPMA_OBJECT_FIXEDTPM, "fixedTPM"},
        {TPMA_OBJECT_FIXEDPARENT, "fixedParent"},
        {TPMA_OBJECT_SENSITIVEDATAORIGIN, "sensitiveDataOrigin"},
        {TPMA_OBJECT_USERWITHAUTH, "userWithAuth"},
        {TPMA_OBJECT_ADMINWITHPOLICY, "adminWithPolicy"},
    };
    size_t i, len = 0;

    buf[0] = 0;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (!(a & t[i].bit))
            continue;
        len += (size_t)snprintf(buf + len, len < n ? n - len : 0, "%s%s",
                                len ? " " : "", t[i].name);
    }
    return buf;
}

/* ECC 公開鍵の座標が同じか */
static int same_ecc_key(const TPM2B_PUBLIC *a, const TPM2B_PUBLIC *b)
{
    const TPMS_ECC_POINT *x = &a->publicArea.unique.ecc;
    const TPMS_ECC_POINT *y = &b->publicArea.unique.ecc;

    return a->publicArea.type == TPM2_ALG_ECC &&
           b->publicArea.type == TPM2_ALG_ECC && x->x.size == y->x.size &&
           x->y.size == y->y.size &&
           memcmp(x->x.buffer, y->x.buffer, x->x.size) == 0 &&
           memcmp(x->y.buffer, y->y.buffer, x->y.size) == 0;
}

/* AK に使えるか: Quote 用の属性に加えて、パスワード(空)で使えること */
static int usable_ak(const TPM2B_PUBLIC *pub, char *why, size_t wcap)
{
    if (vf_check_ak(pub, why, wcap) != 0)
        return 0;
    if (!(pub->publicArea.objectAttributes & TPMA_OBJECT_USERWITHAUTH)) {
        snprintf(why, wcap, "userWithAuth が無い(ポリシー認可の鍵には非対応)");
        return 0;
    }
    return 1;
}

/* ---- 鍵の用意(K1、K2) ---- */

static int prepare_keys(attester *a, const options *o, TPM2B_PUBLIC *ek_pub,
                        TPM2B_PUBLIC *ak_pub)
{
    TPM2B_PUBLIC pub;
    char why[160] = "";
    TSS2_RC rc;
    int ok;

    rp_group("K 鍵の用意(既存の永続鍵があれば使い、無ければ作る)");

    rc = att_read_public(a, o->ek_handle, &pub);
    if (rc == TSS2_RC_SUCCESS && vf_check_ek(&pub, why, sizeof(why)) == 0) {
        rc = att_use_ek(a, o->ek_handle, ek_pub);
        ok = rp_check("K1", "EK を用意できる", rc == TSS2_RC_SUCCESS, "%s",
                      rp_rc_str(rc));
        if (ok)
            rp_info("既存の 0x%08x を使う", o->ek_handle);
    } else {
        if (rc == TSS2_RC_SUCCESS)
            rp_info("0x%08x の鍵は使えない(%s)", o->ek_handle, why);
        rc = att_create_ek(a, ek_pub);
        ok = rp_check("K1", "EK を用意できる", rc == TSS2_RC_SUCCESS, "%s",
                      rp_rc_str(rc));
        if (ok)
            rp_info("L-2 テンプレートで作った(endorsement 階層の primary key)");
    }
    if (!ok)
        return 0;

    if (o->ak_handle) {
        rc = att_read_public(a, o->ak_handle, &pub);
        if (rc == TSS2_RC_SUCCESS) {
            if (!usable_ak(&pub, why, sizeof(why)))
                return rp_check("K2", "AK を用意できる", 0,
                                "0x%08x は AK に使えない: %s", o->ak_handle,
                                why);
            rc = att_use_ak(a, o->ak_handle, ak_pub);
            ok = rp_check("K2", "AK を用意できる", rc == TSS2_RC_SUCCESS,
                          "%s", rp_rc_str(rc));
            if (ok)
                rp_info("既存の 0x%08x を使う", o->ak_handle);
            return ok;
        }
        rp_info("0x%08x に鍵が無い", o->ak_handle);
    }
    rc = att_create_ak(a, ak_pub);
    ok = rp_check("K2", "AK を用意できる", rc == TSS2_RC_SUCCESS, "%s",
                  rp_rc_str(rc));
    if (ok)
        rp_info("ECC P-256 の restricted 署名鍵を作った(owner 階層の primary key)");
    return ok;
}

/* --persist: 作った鍵だけを、空いている永続ハンドルに置く */
static void persist_keys(attester *a, const options *o)
{
    TPM2_HANDLE ak_h = o->ak_handle ? o->ak_handle : ATT_AK_HANDLE;
    TPM2B_PUBLIC pub;
    TSS2_RC rc;

    rp_group("永続化(--persist)");
    if (a->ek_persistent) {
        rp_info("EK: 既に 0x%08x にある", o->ek_handle);
    } else if (att_read_public(a, o->ek_handle, &pub) == TSS2_RC_SUCCESS) {
        rp_info("EK: 0x%08x は別の鍵が使っているので永続化しない",
                o->ek_handle);
    } else {
        rc = att_persist_ek(a, o->ek_handle);
        rp_info("EK: 0x%08x へ永続化: %s", o->ek_handle, rp_rc_str(rc));
    }
    if (a->ak_persistent) {
        rp_info("AK: 既に 0x%08x にある", ak_h);
    } else if (att_read_public(a, ak_h, &pub) == TSS2_RC_SUCCESS) {
        rp_info("AK: 0x%08x は別の鍵が使っているので永続化しない", ak_h);
    } else {
        rc = att_persist_ak(a, ak_h);
        rp_info("AK: 0x%08x へ永続化: %s", ak_h, rp_rc_str(rc));
        if (rc == TSS2_RC_SUCCESS && !o->ak_handle)
            rp_info("次回からは --ak-handle 0x%08x で、この AK を使える", ak_h);
    }
}

/* ---- probe ---- */

static void probe_persistent(attester *a)
{
    TPM2_HANDLE h[MAX_HANDLES];
    size_t n, i;
    TSS2_RC rc;

    rp_group("永続ハンドル");
    rc = att_list_handles(a, TPM2_PERSISTENT_FIRST, h, MAX_HANDLES, &n);
    if (rc != TSS2_RC_SUCCESS) {
        printf("列挙できない: %s\n", rp_rc_str(rc));
        return;
    }
    if (n == 0)
        printf("(なし)\n");
    for (i = 0; i < n; i++) {
        TPM2B_PUBLIC pub;
        char t[32], at[160], why[160];
        TPMA_OBJECT attrs;

        if (att_read_public(a, h[i], &pub) != TSS2_RC_SUCCESS) {
            printf("0x%08x  (公開部分を読めない)\n", h[i]);
            continue;
        }
        attrs = pub.publicArea.objectAttributes;
        printf("0x%08x  %-10s %s\n", h[i], key_type(&pub.publicArea, t,
                                                     sizeof(t)),
               attr_str(attrs, at, sizeof(at)));
        if ((attrs & TPMA_OBJECT_RESTRICTED) && (attrs & TPMA_OBJECT_DECRYPT)) {
            if (vf_check_ek(&pub, why, sizeof(why)) == 0)
                printf("            → EK として使える(--ek-handle 0x%08x)\n",
                       h[i]);
            else
                printf("            → EK か SRK らしいが、このプログラムでは"
                       "使えない(%s)\n", why);
        } else if ((attrs & TPMA_OBJECT_RESTRICTED) &&
                   (attrs & TPMA_OBJECT_SIGN_ENCRYPT)) {
            if (usable_ak(&pub, why, sizeof(why)))
                printf("            → AK として使える(--ak-handle 0x%08x)\n",
                       h[i]);
            else
                printf("            → IAK / AK らしいが、このプログラムでは"
                       "使えない(%s)\n", why);
        }
    }
}

static void probe_nv(attester *a)
{
    TPM2_HANDLE h[MAX_HANDLES];
    size_t n, i;
    TSS2_RC rc;

    rp_group("NV インデックス");
    rc = att_list_handles(a, TPM2_NV_INDEX_FIRST, h, MAX_HANDLES, &n);
    if (rc != TSS2_RC_SUCCESS) {
        printf("列挙できない: %s\n", rp_rc_str(rc));
        return;
    }
    if (n == 0)
        printf("(なし)\n");
    for (i = 0; i < n; i++) {
        uint16_t size = 0;
        TPMA_NV attrs = 0;
        const char *what = "";

        if (h[i] == ATT_NV_EK_CERT_RSA)
            what = "RSA 2048 EK 証明書";
        else if (h[i] == ATT_NV_EK_CERT_ECC)
            what = "ECC P-256 EK 証明書(このプログラムで使う)";
        else if (h[i] >= 0x01C00000 && h[i] <= 0x01C07FFF)
            what = "TCG の EK 証明書・プラットフォーム証明書の範囲";
        att_nv_info(a, h[i], &size, &attrs);
        printf("0x%08x  %5u バイト  %s\n", h[i], size, what);
    }
}

static int cmd_probe(attester *a, const options *o)
{
    TPM2B_PUBLIC l2, pub;
    char why[256];
    uint8_t *der = NULL;
    size_t len;
    TSS2_RC rc;

    probe_persistent(a);
    probe_nv(a);

    /* 一時的に L-2 の EK を作って比べる(終了時に Flush するので何も残らない) */
    rp_group("このプログラムが使う鍵");
    rc = att_create_ek(a, &l2);
    if (rc != TSS2_RC_SUCCESS) {
        printf("EK: L-2 テンプレートで作れない: %s\n", rp_rc_str(rc));
        return 2;
    }
    if (att_read_public(a, o->ek_handle, &pub) == TSS2_RC_SUCCESS) {
        if (vf_check_ek(&pub, why, sizeof(why)) == 0)
            printf("EK: 既存の 0x%08x を使う(L-2 テンプレートの EK と%s)\n",
                   o->ek_handle, same_ecc_key(&pub, &l2) ? "同じ" : "違う");
        else
            printf("EK: 0x%08x は使えない(%s)ので作る\n", o->ek_handle, why);
    } else {
        printf("EK: 0x%08x に無いので、L-2 テンプレートで作る\n", o->ek_handle);
    }

    if (!o->ak_handle)
        printf("AK: owner 階層の primary key として作る\n");
    else if (att_read_public(a, o->ak_handle, &pub) != TSS2_RC_SUCCESS)
        printf("AK: 0x%08x に無いので作る\n", o->ak_handle);
    else if (usable_ak(&pub, why, sizeof(why)))
        printf("AK: 既存の 0x%08x を使う\n", o->ak_handle);
    else
        printf("AK: 0x%08x は使えない(%s)。keys は失敗する\n", o->ak_handle,
               why);

    rc = att_nv_read(a, ATT_NV_EK_CERT_ECC, &der, &len);
    if (rc != TSS2_RC_SUCCESS)
        printf("EK 証明書: 0x%08x を読めない(%s)。E 群は SKIP になる\n",
               ATT_NV_EK_CERT_ECC, rp_rc_str(rc));
    else
        printf("EK 証明書: %zu バイト(検証は Verifier で行う)\n", len);
    free(der);

    {
        tee_ctx *t = NULL;

        why[0] = 0;
        if (tee_open(&t, o->tee, why, sizeof(why)) == 0)
            printf("TEE: %s を使える\n", tee_name());
        else
            printf("TEE: %s を使えない: %s\n", tee_name(), why);
        tee_close(t);
    }
    return 0;
}

/* ---- keys ---- */

static int cmd_keys(attester *a, const options *o, const char *out)
{
    TPM2B_PUBLIC ek_pub, ak_pub;
    TPM2B_NAME name;
    uint8_t *der = NULL;
    size_t len;
    char info[256];
    TSS2_RC rc;

    if (!prepare_keys(a, o, &ek_pub, &ak_pub))
        return rp_finish();
    rc = att_ak_name(a, &name);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "AK の Name を得られない: %s\n", rp_rc_str(rc));
        return 2;
    }
    if (xf_mkdir(out) < 0 || xf_write_TPM2B_PUBLIC(out, "ek.pub", &ek_pub) < 0 ||
        xf_write_TPM2B_PUBLIC(out, "ak.pub", &ak_pub) < 0 ||
        xf_write_TPM2B_NAME(out, "ak.name", &name) < 0)
        return 2;
    rp_info_hex("AK の Name: ", name.name, name.size);

    rp_group("EK 証明書");
    rc = att_nv_read(a, ATT_NV_EK_CERT_ECC, &der, &len);
    if (rc == TSS2_RC_SUCCESS) {
        if (xf_write(out, "ek_cert.der", der, len) < 0) {
            free(der);
            return 2;
        }
        rp_info("NV 0x%08x から %zu バイト読んだ", ATT_NV_EK_CERT_ECC, len);
        free(der);
    } else {
        rp_info("NV 0x%08x を読めない(%s)。Verifier では E 群が SKIP になる",
                ATT_NV_EK_CERT_ECC, rp_rc_str(rc));
    }

    snprintf(info, sizeof(info), "ek=%s 0x%08x\nak=%s 0x%08x\n",
             a->ek_persistent ? "existing" : "created", o->ek_handle,
             a->ak_persistent ? "existing" : "created", o->ak_handle);
    if (xf_write(out, "info.txt", info, strlen(info)) < 0)
        return 2;

    rp_group("T TEE");
    {
        tee_ctx *t = NULL;
        char why[256] = "";
        int ok = tee_open(&t, o->tee, why, sizeof(why)) == 0;

        if (ok) {
            why[0] = 0;
            ok = tee_keys(t, out, why, sizeof(why)) == 0;
        }
        if (rp_check("T0", "TEE を使える(Verifier 用の公開情報を書き出す)",
                     ok, "%s: %s", tee_name(), why) &&
            why[0])
            rp_info("%s: %s", tee_name(), why);
        tee_close(t);
    }

    if (o->persist)
        persist_keys(a, o);
    printf("\n%s/ を Verifier に渡す\n", out);
    return rp_finish();
}

/* ---- respond ---- */

static int respond_quote(attester *a, const char *chal, const char *out,
                         int idx, const uint8_t m[32])
{
    TPML_PCR_SELECTION sel;
    uint8_t nonce[NONCE_LEN];
    char f_nonce[32], f_att[32], f_sig[32], f_pcr[32];
    evidence ev;
    TSS2_RC rc;

    snprintf(f_nonce, sizeof(f_nonce), "nonce%d.bin", idx);
    snprintf(f_att, sizeof(f_att), "quote%d.attest", idx);
    snprintf(f_sig, sizeof(f_sig), "quote%d.sig", idx);
    snprintf(f_pcr, sizeof(f_pcr), "pcrs%d.bin", idx);
    if (xf_read_exact(chal, f_nonce, nonce, NONCE_LEN) < 0) {
        fprintf(stderr, "%s/%s を読めない\n", chal, f_nonce);
        return -1;
    }
    make_selection(&sel);
    rc = att_collect(a, &sel, m, nonce, &ev);
    if (rc == TSS2_RC_SUCCESS &&
        (xf_write_TPM2B_ATTEST(out, f_att, &ev.quote) < 0 ||
         xf_write_TPMT_SIGNATURE(out, f_sig, &ev.sig) < 0 ||
         xf_write_pcrs(out, f_pcr, &ev.pcrs) < 0))
        return -1;
    return rp_check(idx == 1 ? "Q1" : "Q1b",
                    idx == 1 ? "PCR16 に SHA-256(TEE のレポート) を記録して Quote できる"
                             : "測定値を変えてもう一度 Quote できる(N4 用)",
                    rc == TSS2_RC_SUCCESS, "%s", rp_rc_str(rc));
}

static int cmd_respond(attester *a, const options *o, const char *chal,
                       const char *out)
{
    TPM2B_PUBLIC ek_pub, ak_pub;
    TPM2B_NAME name;
    TPM2B_DIGEST secret_s;
    uint8_t *log;
    uint8_t m1[32], m2[32];
    size_t i, len;
    TSS2_RC rc;
    int r, have_s = 0;

    if (!prepare_keys(a, o, &ek_pub, &ak_pub))
        return rp_finish();
    rc = att_ak_name(a, &name);
    if (rc != TSS2_RC_SUCCESS || xf_mkdir(out) < 0 ||
        xf_write_TPM2B_NAME(out, "ak.name", &name) < 0)
        return 2;

    rp_group("C credential activation(判定は Verifier が行う)");
    for (i = 0; i < sizeof(cred_kinds) / sizeof(cred_kinds[0]); i++) {
        TPM2B_ID_OBJECT blob;
        TPM2B_ENCRYPTED_SECRET secret;
        TPM2B_DIGEST got;
        char f_blob[32], f_sec[32], f_rc[32];

        snprintf(f_blob, sizeof(f_blob), "cred_%s.blob", cred_kinds[i]);
        snprintf(f_sec, sizeof(f_sec), "cred_%s.secret", cred_kinds[i]);
        snprintf(f_rc, sizeof(f_rc), "act_%s.rc", cred_kinds[i]);
        if (xf_read_TPM2B_ID_OBJECT(chal, f_blob, &blob) < 0 ||
            xf_read_TPM2B_ENCRYPTED_SECRET(chal, f_sec, &secret) < 0) {
            fprintf(stderr, "%s/%s か %s を読めない\n", chal, f_blob, f_sec);
            return 2;
        }
        rc = att_activate(a, &blob, &secret, &got);
        if (xf_write_rc(out, f_rc, rc) < 0)
            return 2;
        if (i == 0) {
            if (rc == TSS2_RC_SUCCESS &&
                xf_write_TPM2B_DIGEST(out, "act_ok.bin", &got) < 0)
                return 2;
            if (rc == TSS2_RC_SUCCESS && got.size == TEE_SECRET_LEN) {
                secret_s = got;
                have_s = 1;
            }
            rp_check("C1", "ActivateCredential が成功する",
                     rc == TSS2_RC_SUCCESS, "%s", rp_rc_str(rc));
        } else {
            rp_info("cred_%s: TPM の応答: %s", cred_kinds[i], rp_rc_str(rc));
        }
    }

    rp_group("T TEE(credential を渡し、レポートを受け取る)");
    {
        static uint8_t report[TEE_REPORT_MAX];
        uint8_t tag[TEE_TAG_LEN];
        size_t rlen = 0;
        tee_input in;
        tee_ctx *t = NULL;
        char why[256] = "";
        int ok = 0;

        memset(&in, 0, sizeof(in));
        if (!have_s) {
            snprintf(why, sizeof(why), "C1 が不合格で secret が無い");
        } else if (xf_read_exact(chal, TEE_F_NONCE, in.nonce,
                                 TEE_NONCE_LEN) < 0) {
            snprintf(why, sizeof(why), "%s/%s を読めない", chal, TEE_F_NONCE);
        } else if (tee_open(&t, o->tee, why, sizeof(why)) == 0) {
            memcpy(in.secret, secret_s.buffer, TEE_SECRET_LEN);
            in.name_len = name.size;
            memcpy(in.name, name.name, name.size);
            why[0] = 0;
            ok = tee_respond(t, &in, tag, report, sizeof(report), &rlen, why,
                             sizeof(why)) == 0;
        }
        memset(&in, 0, sizeof(in));
        memset(&secret_s, 0, sizeof(secret_s));
        tee_close(t);
        if (ok && (xf_write(out, TEE_F_REPORT, report, rlen) < 0 ||
                   xf_write(out, TEE_F_TAG, tag, TEE_TAG_LEN) < 0))
            return 2;
        if (rp_check("T1", "TEE がレポートと tag を返した", ok, "%s: %s",
                     tee_name(), why))
            rp_info("%s: %s", tee_name(), why);

        /* PCR16 に記録する測定値: SHA-256(TEE のレポート)。2回目(N4 用)は
         * 1bit 変えたレポートのハッシュ。TEE が答えなかったときは空の
         * レポートのハッシュを使う(Verifier の T 群・Q8 が不合格になる) */
        sha256(report, rlen, m1);
        if (rlen > 0)
            report[rlen - 1] ^= 0x01;
        sha256(report, rlen, m2);
        if (rlen == 0)
            m2[0] ^= 0x01;
    }

    rp_group("Q Quote(PCR16 をリセットして測定値を記録する)");
    if (respond_quote(a, chal, out, 1, m1) < 0 ||
        respond_quote(a, chal, out, 2, m2) < 0)
        return 2;

    rp_group("L イベントログ");
    errno = 0;
    r = xf_read_path(o->eventlog, &log, &len);
    if (r == 0 && len > 0) {
        r = xf_write(out, "eventlog.bin", log, len);
        free(log);
        if (r < 0)
            return 2;
        rp_info("%s から %zu バイト読んだ", o->eventlog, len);
    } else {
        rp_info("%s を読めない(%s)。Verifier では L 群が SKIP になる",
                o->eventlog, r == 0 ? "空" : strerror(errno));
        free(log);
    }

    printf("\n%s/ を Verifier に渡す\n", out);
    return rp_finish();
}

/* ---- main ---- */

static void usage(void)
{
    fprintf(stderr,
            "usage: attester [options] probe\n"
            "       attester [options] keys OUT\n"
            "       attester [options] respond CHAL OUT\n"
            "options: --tcti STR  --ek-handle H  --ak-handle H  --persist\n"
            "         --eventlog PATH  --tee ARG\n");
}

static int parse_handle(const char *s, TPM2_HANDLE *h)
{
    char *end;
    unsigned long v = strtoul(s, &end, 0);

    if (*s == 0 || *end != 0 || (v >> 24) != TPM2_HT_PERSISTENT)
        return -1;
    *h = (TPM2_HANDLE)v;
    return 0;
}

int main(int argc, char **argv)
{
    options o = {NULL, ATT_EK_ECC_HANDLE, 0, 0, DEFAULT_EVENTLOG, NULL};
    const char *pos[3];
    int i, npos = 0, ret;
    attester a;
    TSS2_RC rc;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--tcti") && i + 1 < argc) {
            o.tcti = argv[++i];
        } else if (!strcmp(argv[i], "--ek-handle") && i + 1 < argc) {
            if (parse_handle(argv[++i], &o.ek_handle) < 0) {
                fprintf(stderr, "永続ハンドル(0x81xxxxxx)でない: %s\n", argv[i]);
                return 2;
            }
        } else if (!strcmp(argv[i], "--ak-handle") && i + 1 < argc) {
            if (parse_handle(argv[++i], &o.ak_handle) < 0) {
                fprintf(stderr, "永続ハンドル(0x81xxxxxx)でない: %s\n", argv[i]);
                return 2;
            }
        } else if (!strcmp(argv[i], "--persist")) {
            o.persist = 1;
        } else if (!strcmp(argv[i], "--eventlog") && i + 1 < argc) {
            o.eventlog = argv[++i];
        } else if (!strcmp(argv[i], "--tee") && i + 1 < argc) {
            o.tee = argv[++i];
        } else if (argv[i][0] != '-' && npos < 3) {
            pos[npos++] = argv[i];
        } else {
            usage();
            return 2;
        }
    }
    if (npos == 0 ||
        !((!strcmp(pos[0], "probe") && npos == 1) ||
          (!strcmp(pos[0], "keys") && npos == 2) ||
          (!strcmp(pos[0], "respond") && npos == 3))) {
        usage();
        return 2;
    }

    setenv("TSS2_LOG", "esys+none", 0); /* 指定があればそちらを優先 */
    rc = att_init(&a, o.tcti);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "TPM に接続できない: %s\n", rp_rc_str(rc));
        att_fini(&a);
        return 2;
    }
    if (!strcmp(pos[0], "probe"))
        ret = cmd_probe(&a, &o);
    else if (!strcmp(pos[0], "keys"))
        ret = cmd_keys(&a, &o, pos[1]);
    else
        ret = cmd_respond(&a, &o, pos[1], pos[2]);
    att_fini(&a);
    return ret;
}
