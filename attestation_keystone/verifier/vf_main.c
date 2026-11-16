/*
 * vf_main.c — Verifier。TPM の無いマシン(WSL)で動く(OpenSSL と tss2-mu)。
 *
 *   verifier challenge KEYS OUT --state ST
 *       Attester の keys(KEYS)を検査し(K3〜K5、E1〜E3、T0)、credential と
 *       nonce を OUT に書く。答え合わせ用の値と、TEE の検証に使う公開鍵・
 *       Reference Value は ST に置き、Attester には渡さない。
 *   verifier verify RESP --state ST
 *       Attester の respond(RESP)を検査する(K6、C1〜C5、T1〜T5、Q2〜Q8、
 *       T6、N1〜N8、L1〜L2)。
 *
 * TEE の検証は tee_verify.h(TEE ごとの実装)で行う。tag と rd の
 * 再計算は、TEE とは独立に OpenSSL で行う(tee.h)。
 *
 * オプション: --ca FILE(複数可)、--ca-dir DIR、--ignore-critical、
 *             TEE 固有のもの(tv_usage)
 * 終了コード: 0=全項目合格、1=不合格あり、2=引数の誤り・ファイルが読めない
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "ekcert.h"
#include "eventlog.h"
#include "flow.h"
#include "makecred.h"
#include "report.h"
#include "tee.h"
#include "tee_verify.h"
#include "verifier.h"
#include "xfer.h"

#define MAX_CA 16

typedef struct {
    const char *state;
    const char *ca[MAX_CA];
    int n_ca;
    const char *ca_dir;
    int ignore_critical;
} options;

static int same_name(const TPM2B_NAME *a, const TPM2B_NAME *b)
{
    return a->size == b->size && memcmp(a->name, b->name, a->size) == 0;
}

/* ---- tee.h の tag と rd(TEE とは独立に計算する) ---- */

static void tee_tag(const uint8_t *s, const uint8_t nonce[TEE_NONCE_LEN],
                    const TPM2B_NAME *name, uint8_t out[TEE_TAG_LEN])
{
    uint8_t msg[sizeof(TEE_TAG_LABEL) - 1 + TEE_NONCE_LEN + TEE_NAME_MAX];
    size_t n = 0;
    unsigned int len = 0;

    memcpy(msg, TEE_TAG_LABEL, sizeof(TEE_TAG_LABEL) - 1);
    n += sizeof(TEE_TAG_LABEL) - 1;
    memcpy(msg + n, nonce, TEE_NONCE_LEN);
    n += TEE_NONCE_LEN;
    memcpy(msg + n, name->name, name->size);
    n += name->size;
    HMAC(EVP_sha256(), s, TEE_SECRET_LEN, msg, n, out, &len);
}

static void tee_rd(const uint8_t nonce[TEE_NONCE_LEN], const TPM2B_NAME *name,
                   const uint8_t tag[TEE_TAG_LEN], uint8_t out[TEE_RD_LEN])
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned int len = 0;

    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    EVP_DigestUpdate(md, TEE_RD_LABEL, sizeof(TEE_RD_LABEL) - 1);
    EVP_DigestUpdate(md, nonce, TEE_NONCE_LEN);
    EVP_DigestUpdate(md, name->name, name->size);
    EVP_DigestUpdate(md, tag, TEE_TAG_LEN);
    EVP_DigestFinal_ex(md, out, &len);
    EVP_MD_CTX_free(md);
}

/* PCR16 の期待値: SHA-256(レポート) をリセット後の PCR16 に extend した値 */
static void ref16_of(const uint8_t *report, size_t len, uint8_t out[32])
{
    uint8_t m[32];
    unsigned int mlen = 0;

    EVP_Digest(report, len, m, &mlen, EVP_sha256(), NULL);
    vf_pcr16_expected(m, out);
}

/* ---- challenge ---- */

/* E1〜E3: EK 証明書 */
static void check_ek_cert(const char *keys, EVP_PKEY *ek, const options *o)
{
    uint8_t *der;
    size_t len;
    X509 *cert;
    char why[160] = "";

    rp_group("E EK 証明書(EK が本物の TPM にあるか)");
    if (!xf_exists(keys, "ek_cert.der")) {
        rp_skip("E1-3", "EK 証明書の検証",
                "Attester の TPM に EK 証明書(NV 0x01C0000A)が無い");
        return;
    }
    if (xf_read(keys, "ek_cert.der", &der, &len) < 0) {
        rp_check("E1", "EK 証明書を X.509 として解析できる", 0, "読めない");
        return;
    }
    cert = ek_cert_parse(der, len);
    free(der);
    if (!rp_check("E1", "EK 証明書を X.509 として解析できる", cert != NULL,
                  "DER として解析できない"))
        return;
    ek_cert_print(cert);
    rp_check("E2", "証明書の公開鍵が EK と一致",
             ek && ek_cert_matches(cert, ek, why, sizeof(why)) == 0, "%s",
             ek ? why : "EK 公開鍵を変換できない");
    if (o->n_ca == 0 && !o->ca_dir) {
        rp_skip("E3", "製造元の CA で証明書を検証できる",
                "--ca / --ca-dir の指定が無い");
    } else {
        why[0] = 0;
        rp_check("E3", "製造元の CA で証明書を検証できる",
                 ek_cert_verify(cert, o->ca, o->n_ca, o->ca_dir,
                                o->ignore_critical, why, sizeof(why)) == 0,
                 "%s", why);
        if (o->ignore_critical)
            rp_info("--ignore-critical: 未知の critical 拡張を無視して検証した");
    }
    X509_free(cert);
}

static int write_cred(const char *dir, const char *kind,
                      const TPM2B_ID_OBJECT *blob,
                      const TPM2B_ENCRYPTED_SECRET *secret)
{
    char f_blob[32], f_sec[32];

    snprintf(f_blob, sizeof(f_blob), "cred_%s.blob", kind);
    snprintf(f_sec, sizeof(f_sec), "cred_%s.secret", kind);
    return xf_write_TPM2B_ID_OBJECT(dir, f_blob, blob) < 0 ||
                   xf_write_TPM2B_ENCRYPTED_SECRET(dir, f_sec, secret) < 0
               ? -1
               : 0;
}

/* C1〜C5 用の credential 4種類を作る。答え(cred)は正しいものだけ覚えておく */
static int make_challenge(EVP_PKEY *ek, const uint8_t name[TPM_NAME_LEN],
                          const char *out, uint8_t cred[CRED_LEN])
{
    TPM2B_ID_OBJECT blob;
    TPM2B_ENCRYPTED_SECRET secret;
    uint8_t bad_name[TPM_NAME_LEN], junk[CRED_LEN];
    EVP_PKEY *other;
    int ok;

    if (RAND_bytes(cred, CRED_LEN) != 1 || RAND_bytes(junk, CRED_LEN) != 1)
        return -1;
    if (vf_make_credential(ek, name, TPM_NAME_LEN, cred, CRED_LEN, &blob,
                           &secret) < 0 ||
        write_cred(out, "ok", &blob, &secret) < 0)
        return -1;

    memcpy(bad_name, name, TPM_NAME_LEN);
    bad_name[TPM_NAME_LEN - 1] ^= 0x01;
    if (vf_make_credential(ek, bad_name, TPM_NAME_LEN, junk, CRED_LEN, &blob,
                           &secret) < 0 ||
        write_cred(out, "badname", &blob, &secret) < 0)
        return -1;

    if (vf_make_credential(ek, name, TPM_NAME_LEN, junk, CRED_LEN, &blob,
                           &secret) < 0)
        return -1;
    blob.credential[2] ^= 0x01; /* TPM2B_DIGEST(outerHMAC) の先頭 */
    if (write_cred(out, "badhmac", &blob, &secret) < 0)
        return -1;

    other = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    ok = other &&
         vf_make_credential(other, name, TPM_NAME_LEN, junk, CRED_LEN, &blob,
                            &secret) == 0 &&
         write_cred(out, "badek", &blob, &secret) == 0;
    EVP_PKEY_free(other);
    return ok ? 0 : -1;
}

static int cmd_challenge(const char *keys, const char *out, const options *o)
{
    TPM2B_PUBLIC ek_pub, ak_pub;
    TPM2B_NAME tpm_name;
    EVP_PKEY *ek = NULL, *ak = NULL;
    uint8_t name[TPM_NAME_LEN], cred[CRED_LEN];
    uint8_t nonce1[NONCE_LEN], nonce2[NONCE_LEN], nonce_t[TEE_NONCE_LEN];
    char why[160];
    int keys_ok, ret = 2;

    if (xf_read_TPM2B_PUBLIC(keys, "ek.pub", &ek_pub) < 0 ||
        xf_read_TPM2B_PUBLIC(keys, "ak.pub", &ak_pub) < 0 ||
        xf_read_TPM2B_NAME(keys, "ak.name", &tpm_name) < 0) {
        fprintf(stderr, "%s/ の ek.pub・ak.pub・ak.name を読めない\n", keys);
        return 2;
    }

    rp_group("K 公開鍵の検査");
    why[0] = 0;
    keys_ok = rp_check("K3", "EK 公開鍵が MakeCredential の前提を満たす",
                       vf_check_ek(&ek_pub, why, sizeof(why)) == 0, "%s", why);
    why[0] = 0;
    keys_ok &= rp_check("K4", "AK 公開鍵が Quote 用の鍵の属性を持つ",
                        vf_check_ak(&ak_pub, why, sizeof(why)) == 0, "%s", why);
    ek = tpm_ecc_to_evp(&ek_pub);
    ak = tpm_ecc_to_evp(&ak_pub);
    keys_ok &= ek && ak;
    keys_ok &= rp_check("K5", "Verifier が計算した AK の Name が TPM の Name と一致",
                        tpm_name_of(&ak_pub, name) == 0 &&
                            tpm_name.size == TPM_NAME_LEN &&
                            memcmp(tpm_name.name, name, TPM_NAME_LEN) == 0,
                        "Name が違う");

    check_ek_cert(keys, ek, o);

    if (xf_mkdir(out) < 0 || xf_mkdir(o->state) < 0)
        goto out;
    tv_challenge(keys, o->state); /* 不合格でも challenge は作る(T 群が不合格になる) */

    if (!keys_ok) {
        printf("       鍵の検査に通らないため、challenge を作らない\n");
        ret = rp_finish();
        goto out;
    }
    if (make_challenge(ek, name, out, cred) < 0) {
        fprintf(stderr, "credential を作れない\n");
        goto out;
    }
    if (RAND_bytes(nonce1, NONCE_LEN) != 1 ||
        RAND_bytes(nonce2, NONCE_LEN) != 1 ||
        RAND_bytes(nonce_t, TEE_NONCE_LEN) != 1 ||
        xf_write(out, "nonce1.bin", nonce1, NONCE_LEN) < 0 ||
        xf_write(out, "nonce2.bin", nonce2, NONCE_LEN) < 0 ||
        xf_write(out, TEE_F_NONCE, nonce_t, TEE_NONCE_LEN) < 0)
        goto out;
    /* 答え合わせ用。Attester には渡さない */
    if (xf_write(o->state, "cred.bin", cred, CRED_LEN) < 0 ||
        xf_write(o->state, "nonce1.bin", nonce1, NONCE_LEN) < 0 ||
        xf_write(o->state, "nonce2.bin", nonce2, NONCE_LEN) < 0 ||
        xf_write(o->state, TEE_F_NONCE, nonce_t, TEE_NONCE_LEN) < 0 ||
        xf_write_TPM2B_PUBLIC(o->state, "ak.pub", &ak_pub) < 0 ||
        xf_write_TPM2B_NAME(o->state, "ak.name", &tpm_name) < 0)
        goto out;
    printf("\n%s/ を Attester に渡す(%s/ は手元に残す)\n", out, o->state);
    ret = rp_finish();
out:
    EVP_PKEY_free(ek);
    EVP_PKEY_free(ak);
    return ret;
}

/* ---- verify ---- */

/* C3〜C5: TPM が拒否したか */
static void check_reject(const char *resp, const char *id, const char *kind,
                         const char *title)
{
    char f_rc[32];
    TSS2_RC rc;

    snprintf(f_rc, sizeof(f_rc), "act_%s.rc", kind);
    if (xf_read_rc(resp, f_rc, &rc) < 0) {
        rp_check(id, title, 0, "%s が無い", f_rc);
        return;
    }
    rp_check(id, title, rc != TSS2_RC_SUCCESS, "復元できてしまった");
    if (rc != TSS2_RC_SUCCESS)
        rp_info("TPM の応答: %s", rp_rc_str(rc));
}

static int read_quote(const char *resp, int idx, TPM2B_ATTEST *quote,
                      TPMT_SIGNATURE *sig, pcr_values *pcrs)
{
    char f_att[32], f_sig[32], f_pcr[32];

    snprintf(f_att, sizeof(f_att), "quote%d.attest", idx);
    snprintf(f_sig, sizeof(f_sig), "quote%d.sig", idx);
    snprintf(f_pcr, sizeof(f_pcr), "pcrs%d.bin", idx);
    return xf_read_TPM2B_ATTEST(resp, f_att, quote) < 0 ||
                   xf_read_TPMT_SIGNATURE(resp, f_sig, sig) < 0 ||
                   xf_read_pcrs(resp, f_pcr, pcrs) < 0
               ? -1
               : 0;
}

/* L1〜L2: イベントログをリプレイし、Quote された PCR0〜7 と比べる */
static void check_eventlog(const char *resp, const pcr_values *pcrs,
                           int quote_ok)
{
    uint8_t *log;
    size_t len;
    el_result el;
    char why[160] = "", bad[128] = "";
    int i, ok = 1;

    rp_group("L イベントログ(PCR0〜7 が起動時の記録と一致するか)");
    if (!xf_exists(resp, "eventlog.bin")) {
        rp_skip("L1-2", "イベントログの照合",
                "Attester がイベントログを返していない(measured boot が無いか、"
                "読めなかった)");
        return;
    }
    if (xf_read(resp, "eventlog.bin", &log, &len) < 0) {
        rp_check("L1", "イベントログを解析できる", 0, "読めない");
        return;
    }
    i = el_replay_sha256(log, len, &el, why, sizeof(why));
    free(log);
    if (!rp_check("L1", "イベントログを解析できる", i == 0, "%s", why))
        return;
    rp_info("イベント %u 件、StartupLocality %u", el.n_events, el.locality);
    if (!quote_ok) {
        rp_skip("L2", "リプレイした PCR0〜7 が Quote の値と一致",
                "Quote が合格していない");
        return;
    }
    for (i = 0; i < 8; i++) {
        if (pcrs->have[i] && memcmp(pcrs->value[i], el.pcrs.value[i], 32) == 0)
            continue;
        ok = 0;
        snprintf(bad + strlen(bad), sizeof(bad) - strlen(bad), " PCR%d", i);
    }
    rp_check("L2", "リプレイした PCR0〜7 が Quote の値と一致", ok,
             "一致しない:%s", bad);
    for (i = 0; i < 8; i++) {
        if (ok && el.n_extend[i])
            continue;
        printf("       PCR%d(%u 件)\n", i, el.n_extend[i]);
        rp_info_hex("  Quote : ", pcrs->value[i], 32);
        rp_info_hex("  ログ  : ", el.pcrs.value[i], 32);
    }
}

static int cmd_verify(const char *resp, const options *o)
{
    TPM2B_PUBLIC ak_pub;
    TPM2B_NAME st_name, resp_name;
    TPM2B_DIGEST got;
    TPM2B_ATTEST quote;
    TPMT_SIGNATURE sig;
    TPML_PCR_SELECTION sel;
    pcr_values pcrs;
    EVP_PKEY *ak = NULL;
    uint8_t cred[CRED_LEN], nonce1[NONCE_LEN], nonce2[NONCE_LEN];
    uint8_t nonce_t[TEE_NONCE_LEN], tag[TEE_TAG_LEN], ref16[32];
    uint8_t *report = NULL;
    size_t rlen = 0;
    tv_result tr;
    quote_result qr;
    TSS2_RC rc;
    int activated, quote_ok = 0, have_quote = 0, have_tee = 0, tee_ok = 0;

    memset(&pcrs, 0, sizeof(pcrs));
    memset(&qr, 0, sizeof(qr));
    if (xf_read_exact(o->state, "cred.bin", cred, CRED_LEN) < 0 ||
        xf_read_exact(o->state, "nonce1.bin", nonce1, NONCE_LEN) < 0 ||
        xf_read_exact(o->state, "nonce2.bin", nonce2, NONCE_LEN) < 0 ||
        xf_read_exact(o->state, TEE_F_NONCE, nonce_t, TEE_NONCE_LEN) < 0 ||
        xf_read_TPM2B_PUBLIC(o->state, "ak.pub", &ak_pub) < 0 ||
        xf_read_TPM2B_NAME(o->state, "ak.name", &st_name) < 0) {
        fprintf(stderr, "%s/ を読めない(先に challenge を実行する)\n",
                o->state);
        return 2;
    }
    ak = tpm_ecc_to_evp(&ak_pub);
    if (!ak) {
        fprintf(stderr, "AK 公開鍵を変換できない\n");
        return 2;
    }
    make_selection(&sel);
    memset(&tr, 0, sizeof(tr));

    rp_group("K 鍵の同一性");
    activated = rp_check("K6", "respond の AK が keys の AK と同じ",
                         xf_read_TPM2B_NAME(resp, "ak.name", &resp_name) == 0 &&
                             same_name(&st_name, &resp_name),
                         "Name が違う(TPM2_Clear などで鍵が変わった?)");

    rp_group("C credential activation(AK が EK と同じ TPM にあるか)");
    if (xf_read_rc(resp, "act_ok.rc", &rc) < 0) {
        rp_check("C1", "ActivateCredential が成功する", 0, "act_ok.rc が無い");
        rc = TSS2_ESYS_RC_GENERAL_FAILURE;
    } else {
        rp_check("C1", "ActivateCredential が成功する", rc == TSS2_RC_SUCCESS,
                 "%s", rp_rc_str(rc));
    }
    activated &= rp_check("C2", "復元された値が Verifier の乱数と一致する",
                          rc == TSS2_RC_SUCCESS &&
                              xf_read_TPM2B_DIGEST(resp, "act_ok.bin", &got) == 0 &&
                              got.size == CRED_LEN &&
                              memcmp(got.buffer, cred, CRED_LEN) == 0,
                          "%s", rc == TSS2_RC_SUCCESS ? "値が違う" : "C1 が不合格");
    if (!activated) {
        rp_skip("C3-5", "Name・HMAC・EK の違いによる拒否", "K6 か C2 が不合格");
    } else {
        check_reject(resp, "C3", "badname",
                     "AK と違う Name に束縛した credential を TPM が拒否する");
        check_reject(resp, "C4", "badhmac",
                     "HMAC を1bit変えた credential を TPM が拒否する");
        check_reject(resp, "C5", "badek",
                     "別の EK 宛てに作った credential を TPM が拒否する");
    }

    rp_group("T TEE(credential が TEE に届き、TEE のレポートが正しいか)");
    have_tee = xf_read(resp, TEE_F_REPORT, &report, &rlen) == 0 &&
               xf_read_exact(resp, TEE_F_TAG, tag, TEE_TAG_LEN) == 0;
    if (!activated) {
        /* secret が Verifier の渡したものと確かめられていない */
        rp_skip("T1-5", "TEE の検証", "AK の credential activation が不合格");
    } else if (rp_check("T1", "Attester が TEE のレポートと tag を返した",
                        have_tee, "%s・%s が無い", TEE_F_REPORT, TEE_F_TAG)) {
        char why[200] = "";
        uint8_t exp_tag[TEE_TAG_LEN], exp_rd[TEE_RD_LEN];
        int t2, t3, t4, t5;

        if (tv_load(o->state, why, sizeof(why)) < 0)
            snprintf(tr.why, sizeof(tr.why), "%s", why);
        else
            tv_appraise(report, rlen, &tr);
        t2 = rp_check("T2", "TEE のレポートの署名を検証できる",
                      tr.parsed && tr.signature, "%s", tr.why);
        if (tr.measurement < 0) {
            rp_skip("T3", "TEE の測定値が Reference Value と一致",
                    "challenge で Reference Value を指定していない");
            t3 = 1;
        } else {
            t3 = rp_check("T3", "TEE の測定値が Reference Value と一致",
                          tr.parsed && tr.measurement == 1, "%s", tr.why);
        }
        tee_rd(nonce_t, &st_name, tag, exp_rd);
        t4 = rp_check("T4", "レポートの rd が nonce_T・AK の Name・tag から"
                            "計算した値と一致(新しさと AK への束縛)",
                      tr.parsed && memcmp(tr.rd, exp_rd, TEE_RD_LEN) == 0,
                      "rd が違う");
        tee_tag(cred, nonce_t, &st_name, exp_tag);
        t5 = rp_check("T5", "tag が Verifier の secret から計算した値と一致"
                            "(credential が TEE に届いた)",
                      memcmp(tag, exp_tag, TEE_TAG_LEN) == 0, "tag が違う");
        tv_print(report, rlen);
        tee_ok = t2 && t3 && t4 && t5;
    }
    /* PCR16 の期待値は、受け取ったレポートのハッシュから計算する。
     * レポートが無ければ、リセット後に extend した PCR16 が取りえない
     * 全ゼロにして、Q8 を不合格にする */
    if (have_tee)
        ref16_of(report, rlen, ref16);
    else
        memset(ref16, 0, sizeof(ref16));

    rp_group("Q Quote(nonce と PCR0〜7・16 を AK で署名させて検証する)");
    if (!activated) {
        /* 同居を確かめていない AK の Quote は信用する根拠が無い */
        rp_skip("Q1-8", "Quote の検証", "AK の credential activation が不合格");
    } else {
        have_quote = rp_check("Q1", "Attester が Quote と PCR 値を返した",
                              read_quote(resp, 1, &quote, &sig, &pcrs) == 0,
                              "quote1.attest・quote1.sig・pcrs1.bin が無い");
        if (have_quote) {
            vf_verify_quote(&quote, &sig, ak, nonce1, NONCE_LEN, &sel, &pcrs,
                            ref16, &qr);
            flow_report_quote(&qr);
            rp_info_hex("PCR16: ", pcrs.value[16], 32);
            quote_ok = vf_quote_ok(&qr, 1);
        }
    }
    if (!have_quote || !have_tee) {
        rp_skip("T6", "Quote の PCR16 が TEE のレポートに束縛されている",
                "Quote か TEE のレポートが無い");
    } else {
        rp_check("T6", "Quote の PCR16 が TEE のレポートに束縛されている",
                 quote_ok && tr.signature,
                 "%s", !quote_ok ? "Quote が不合格(Q8 を参照)"
                                 : "レポートの署名が不合格(T2)");
    }

    rp_group("N 攻撃・誤りの検知(Verifier が見破れるか)");
    if (!quote_ok) {
        rp_skip("N1-4", "攻撃・誤りの検知", "正しい Quote が合格していない");
    } else {
        TPM2B_ATTEST quote2;
        TPMT_SIGNATURE sig2;
        pcr_values pcrs2;
        quote_result qr2;

        flow_negative_offline(&quote, &sig, ak, nonce1, &sel, &pcrs, ref16);
        if (read_quote(resp, 2, &quote2, &sig2, &pcrs2) < 0) {
            rp_check("N4", "測定値が変わると Reference Value の照合が不合格", 0,
                     "quote2 が無い");
        } else {
            vf_verify_quote(&quote2, &sig2, ak, nonce2, NONCE_LEN, &sel,
                            &pcrs2, ref16, &qr2);
            flow_report_n4(&qr2);
        }
    }
    if (!quote_ok || !tee_ok) {
        rp_skip("N5-8", "TEE に関する攻撃・誤りの検知",
                "正しい Quote か TEE のレポートが合格していない");
    } else {
        uint8_t *bad = malloc(rlen);
        uint8_t fake[TEE_SECRET_LEN], fresh[TEE_NONCE_LEN];
        uint8_t t_[TEE_TAG_LEN], rd_[TEE_RD_LEN], ref_[32];
        tv_result tb;
        quote_result qb;

        if (!bad) {
            EVP_PKEY_free(ak);
            free(report);
            return 2;
        }
        memcpy(bad, report, rlen);
        bad[tv_rd_offset()] ^= 0x01;
        tv_appraise(bad, rlen, &tb);
        rp_check("N5", "TEE のレポートを1bit改ざんすると署名検証が不合格",
                 !tb.signature, "合格してしまった");

        RAND_bytes(fake, sizeof(fake));
        tee_tag(fake, nonce_t, &st_name, t_);
        rp_check("N6", "別の secret で計算した tag は一致しない"
                       "(credential を持たない TEE の検知)",
                 memcmp(t_, tag, TEE_TAG_LEN) != 0, "一致してしまった");

        memcpy(bad, report, rlen);
        bad[rlen - 1] ^= 0x01;
        ref16_of(bad, rlen, ref_);
        vf_verify_quote(&quote, &sig, ak, nonce1, NONCE_LEN, &sel, &pcrs, ref_,
                        &qb);
        rp_check("N7", "別のレポートに差し替えると PCR16 の照合だけが不合格"
                       "(Quote との束縛)",
                 qb.signature && qb.digest && !qb.reference,
                 "signature=%d digest=%d reference=%d", qb.signature,
                 qb.digest, qb.reference);

        RAND_bytes(fresh, sizeof(fresh));
        tee_rd(fresh, &st_name, tag, rd_);
        rp_check("N8", "新しい nonce_T で計算した rd とは一致しない"
                       "(古いレポートの再送の検知)",
                 memcmp(rd_, tr.rd, TEE_RD_LEN) != 0, "一致してしまった");
        free(bad);
    }

    /* L2 は PCR0〜7 だけを見るので、Reference Value(PCR16)は問わない */
    check_eventlog(resp, &pcrs, have_quote && activated && vf_quote_ok(&qr, 0));

    EVP_PKEY_free(ak);
    free(report);
    return rp_finish();
}

/* ---- main ---- */

static void usage(void)
{
    fprintf(stderr,
            "usage: verifier challenge KEYS OUT --state ST [--ca FILE]...\n"
            "                [--ca-dir DIR] [--ignore-critical]\n"
            "       verifier verify RESP --state ST\n"
            "%s", tv_usage());
}

int main(int argc, char **argv)
{
    options o;
    const char *pos[3];
    int i, npos = 0;

    memset(&o, 0, sizeof(o));
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--state") && i + 1 < argc) {
            o.state = argv[++i];
        } else if (!strcmp(argv[i], "--ca") && i + 1 < argc) {
            if (o.n_ca == MAX_CA) {
                fprintf(stderr, "--ca は %d 個まで\n", MAX_CA);
                return 2;
            }
            o.ca[o.n_ca++] = argv[++i];
        } else if (!strcmp(argv[i], "--ca-dir") && i + 1 < argc) {
            o.ca_dir = argv[++i];
        } else if (!strcmp(argv[i], "--ignore-critical")) {
            o.ignore_critical = 1;
        } else if (argv[i][0] != '-' && npos < 3) {
            pos[npos++] = argv[i];
        } else if (i + 1 < argc && tv_parse_opt(argv[i], argv[i + 1]) == 1) {
            i++;
        } else {
            usage();
            return 2;
        }
    }
    if (!o.state || npos == 0) {
        usage();
        return 2;
    }
    if (!strcmp(pos[0], "challenge") && npos == 3)
        return cmd_challenge(pos[1], pos[2], &o);
    if (!strcmp(pos[0], "verify") && npos == 2)
        return cmd_verify(pos[1], &o);
    usage();
    return 2;
}
