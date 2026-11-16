/*
 * eventlog.h — Verifier 側: TCG2 イベントログ(crypto-agile 形式)のリプレイ。
 *
 * Linux では /sys/kernel/security/tpm0/binary_bios_measurements にある。
 * TCG PC Client Platform Firmware Profile の形式:
 *   先頭   TCG_PCR_EVENT(SHA1 形式)。中身は "Spec ID Event03" で、
 *          ログに含まれるハッシュアルゴリズムとダイジェスト長の一覧
 *   以降   TCG_PCR_EVENT2: pcrIndex, eventType, TPML_DIGEST_VALUES, event
 * 数値はすべてリトルエンディアン。
 */
#ifndef EVENTLOG_H
#define EVENTLOG_H

#include <stddef.h>
#include <stdint.h>

#include "attester.h"

typedef struct {
    uint32_t n_events;            /* SpecID を除くイベント数 */
    uint32_t n_extend[ATT_MAX_PCR]; /* PCR ごとに extend したイベント数 */
    uint8_t locality;             /* StartupLocality(無ければ 0) */
    pcr_values pcrs;              /* リプレイした sha256 バンクの値 */
} el_result;

/* log をリプレイする。0=成功(失敗時は why に理由) */
int el_replay_sha256(const uint8_t *log, size_t len, el_result *r,
                     char *why, size_t wcap);

#endif
