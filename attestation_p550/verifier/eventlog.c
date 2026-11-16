/*
 * eventlog.c — TCG2 イベントログのリプレイ。eventlog.h を参照。
 */
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <tss2/tss2_tpm2_types.h>

#include "eventlog.h"

#define WHY(...) snprintf(why, wcap, __VA_ARGS__)

#define EV_NO_ACTION 0x00000003
#define MAX_ALGS     16

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

static int extend(uint8_t pcr[32], const uint8_t digest[32])
{
    uint8_t buf[64];
    unsigned int len = 0;

    memcpy(buf, pcr, 32);
    memcpy(buf + 32, digest, 32);
    return EVP_Digest(buf, sizeof(buf), pcr, &len, EVP_sha256(), NULL) &&
           len == 32;
}

int el_replay_sha256(const uint8_t *log, size_t len, el_result *r,
                     char *why, size_t wcap)
{
    uint16_t alg_id[MAX_ALGS], alg_size[MAX_ALGS];
    uint32_t n_alg, i, esize;
    const uint8_t *ev;
    size_t off;
    int have_sha256 = 0;

    memset(r, 0, sizeof(*r));

    /* 先頭: TCG_PCR_EVENT = pcrIndex(4) eventType(4) digest(20) eventSize(4) */
    if (len < 32)
        return WHY("ログが短すぎる (%zu バイト)", len), -1;
    esize = le32(log + 28);
    if (le32(log + 4) != EV_NO_ACTION || esize > len - 32)
        return WHY("先頭が SpecID イベントでない"), -1;
    ev = log + 32;
    /* TCG_EfiSpecIDEventStruct: signature(16) platformClass(4)
     * specVersionMinor/Major/errata/uintnSize(各1) numberOfAlgorithms(4)
     * {algorithmId(2) digestSize(2)}* vendorInfoSize(1) vendorInfo */
    if (esize < 28 || memcmp(ev, "Spec ID Event03", 16) != 0)
        return WHY("crypto-agile 形式でない(SHA1 だけの古い形式)"), -1;
    n_alg = le32(ev + 24);
    if (n_alg == 0 || n_alg > MAX_ALGS || 28 + 4 * (size_t)n_alg > esize)
        return WHY("アルゴリズムの数がおかしい (%u)", n_alg), -1;
    for (i = 0; i < n_alg; i++) {
        alg_id[i] = le16(ev + 28 + 4 * i);
        alg_size[i] = le16(ev + 30 + 4 * i);
        if (alg_id[i] == TPM2_ALG_SHA256 && alg_size[i] == 32)
            have_sha256 = 1;
    }
    if (!have_sha256)
        return WHY("ログに sha256 バンクが無い"), -1;
    off = 32 + esize;

    /* リセット直後の値: PCR17〜22 は全 0xFF(D-RTM 用)、ほかは全ゼロ */
    for (i = 17; i <= 22; i++)
        memset(r->pcrs.value[i], 0xFF, 32);

    while (off < len) {
        uint32_t pcr, type, count, c;
        const uint8_t *sha = NULL;

        if (len - off < 12)
            return WHY("イベント %u の途中で終わっている", r->n_events), -1;
        pcr = le32(log + off);
        type = le32(log + off + 4);
        count = le32(log + off + 8);
        off += 12;
        for (c = 0; c < count; c++) {
            uint16_t alg, size = 0;

            if (len - off < 2)
                return WHY("イベント %u の途中で終わっている", r->n_events),
                       -1;
            alg = le16(log + off);
            for (i = 0; i < n_alg; i++)
                if (alg_id[i] == alg)
                    size = alg_size[i];
            if (size == 0)
                return WHY("イベント %u に SpecID に無いアルゴリズム 0x%04x",
                           r->n_events, alg), -1;
            if (len - off - 2 < size)
                return WHY("イベント %u の途中で終わっている", r->n_events),
                       -1;
            if (alg == TPM2_ALG_SHA256)
                sha = log + off + 2;
            off += 2 + (size_t)size;
        }
        if (len - off < 4)
            return WHY("イベント %u の途中で終わっている", r->n_events), -1;
        esize = le32(log + off);
        off += 4;
        if (esize > len - off)
            return WHY("イベント %u の途中で終わっている", r->n_events), -1;
        ev = log + off;
        off += esize;
        r->n_events++;

        if (type == EV_NO_ACTION) {
            /* extend されない。StartupLocality だけは PCR0 の初期値を決める */
            if (pcr == 0 && esize >= 17 &&
                memcmp(ev, "StartupLocality", 16) == 0) {
                r->locality = ev[16];
                r->pcrs.value[0][31] = ev[16];
            }
            continue;
        }
        if (pcr >= ATT_MAX_PCR)
            return WHY("イベント %u の PCR 番号がおかしい (%u)", r->n_events,
                       pcr), -1;
        if (!sha)
            return WHY("イベント %u に sha256 のダイジェストが無い",
                       r->n_events), -1;
        if (!extend(r->pcrs.value[pcr], sha))
            return WHY("SHA-256 を計算できない"), -1;
        r->n_extend[pcr]++;
    }
    for (i = 0; i < ATT_MAX_PCR; i++)
        r->pcrs.have[i] = 1;
    return 0;
}
