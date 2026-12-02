/*
 * flow.c — 手順の部品。flow.h を参照。
 */
#include <string.h>

#include <openssl/rand.h>

#include "flow.h"
#include "report.h"

void make_selection(TPML_PCR_SELECTION *sel)
{
    memset(sel, 0, sizeof(*sel));
    sel->count = 1;
    sel->pcrSelections[0].hash = TPM2_ALG_SHA256;
    sel->pcrSelections[0].sizeofSelect = 3;
    sel->pcrSelections[0].pcrSelect[0] = 0xFF; /* PCR0〜7 */
    sel->pcrSelections[0].pcrSelect[2] = 0x01; /* PCR16 */
}

void measurement_of(const char *label, uint8_t out[32])
{
    unsigned int len = 0;

    EVP_Digest(label, strlen(label), out, &len, EVP_sha256(), NULL);
}

void flow_report_quote(const quote_result *qr)
{
    rp_check("Q2", "TPMS_ATTEST の magic が TPM_GENERATED_VALUE",
             qr->parsed && qr->magic, "%s", qr->why);
    rp_check("Q3", "TPMS_ATTEST の type が ATTEST_QUOTE", qr->type, "%s",
             qr->why);
    rp_check("Q4", "extraData が Verifier の nonce と一致", qr->nonce, "%s",
             qr->why);
    rp_check("Q5", "quote 内の PCR 選択が要求どおり", qr->selection, "%s",
             qr->why);
    rp_check("Q6", "署名を activation 済みの AK で検証できる", qr->signature,
             "%s", qr->why);
    rp_check("Q7", "PCR 値から再計算した pcrDigest が一致", qr->digest, "%s",
             qr->why);
    rp_check("Q8", "PCR16 が期待値(Reference Value)と一致", qr->reference,
             "%s", qr->why);
}

void flow_negative_offline(const TPM2B_ATTEST *quote,
                           const TPMT_SIGNATURE *sig, EVP_PKEY *ak,
                           const uint8_t nonce[NONCE_LEN],
                           const TPML_PCR_SELECTION *sel,
                           const pcr_values *pcrs, const uint8_t ref16[32])
{
    quote_result qr;

    {
        uint8_t fresh[NONCE_LEN];

        RAND_bytes(fresh, NONCE_LEN);
        vf_verify_quote(quote, sig, ak, fresh, NONCE_LEN, sel, pcrs, ref16,
                        &qr);
        rp_check("N1", "古い Quote を新しい nonce で検証すると不合格(再送の検知)",
                 !qr.nonce && !vf_quote_ok(&qr, 1), "合格してしまった");
    }
    {
        TPM2B_ATTEST t = *quote;

        t.attestationData[t.size - 1] ^= 0x01; /* pcrDigest の末尾 */
        vf_verify_quote(&t, sig, ak, nonce, NONCE_LEN, sel, pcrs, ref16, &qr);
        rp_check("N2", "Quote を1bit改ざんすると署名検証が不合格",
                 !qr.signature, "合格してしまった");
    }
    {
        EVP_PKEY *fake = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");

        vf_verify_quote(quote, sig, fake, nonce, NONCE_LEN, sel, pcrs, ref16,
                        &qr);
        rp_check("N3", "activation していない別の鍵では署名検証が不合格",
                 fake && !qr.signature, "合格してしまった");
        EVP_PKEY_free(fake);
    }
}

void flow_report_n4(const quote_result *qr)
{
    /* 署名と pcrDigest は正しい(TPM は正直に報告している)が、
     * 測定値が期待と違うことを Reference Value で見つける */
    rp_check("N4", "測定値が変わると Reference Value の照合だけが不合格",
             qr->signature && qr->digest && !qr->reference,
             "signature=%d digest=%d reference=%d", qr->signature, qr->digest,
             qr->reference);
}
