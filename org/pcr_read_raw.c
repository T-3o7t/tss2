/*
 * pcr_read_raw.c
 *
 * tpm2-tss (ESAPI/SAPI) を一切使わずに TPM2_PCR_Read を実行する。
 * 生の TPM2 コマンドバイト列を組み立てて /dev/tpmrm0 に write() し、
 * 応答を read() して自前でパースする。
 *
 * 既存の ../PCR_Read/PCR_Read.c (Esys_PCR_Read 版) と同じく、
 * SHA-256 バンクの PCR 0..7 を読み出して "PCR[n]: <hex>" 形式で表示する。
 * 読み出す PCR を変えたい場合は下の SEL_* を書き換える
 * (1 バンク・最大 8 PCR = TPM2_PCR_Read 1 回呼び出しの範囲)。
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

/* ---- TPM2 定数 (tss2 ヘッダを使わないので自前定義) ---------------------- */
#define TPM_DEVICE            "/dev/tpmrm0"
#define TPM_ST_NO_SESSIONS    0x8001u
#define TPM_CC_PCR_Read       0x0000017Eu
#define TPM_ALG_SHA256        0x000Bu
#define TPM_RC_SUCCESS        0x00000000u

#define TPM_HEADER_SIZE       10          /* tag(2) + size(4) + code/rc(4)   */
#define RESP_BUF_SIZE         4096        /* PCR_Read 応答には十分            */

/* ---- 読み出す PCR の選択 (../PCR_Read/PCR_Read.c と同じ固定値) ---------- *
 *   pcrSelect[0] -> PCR  0..7
 *   pcrSelect[1] -> PCR  8..15
 *   pcrSelect[2] -> PCR 16..23
 */
#define SEL_HASH_ALG          TPM_ALG_SHA256
#define SEL_SIZEOF_SELECT     3

static const uint8_t SEL_PCR_BITMAP[SEL_SIZEOF_SELECT] = { 0xFF, 0x00, 0x00 };

/* ---- ビッグエンディアン読み書きヘルパ ---------------------------------- */

static void
put_u16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static void
put_u32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint16_t
get_u16_be(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | (uint16_t)p[1]);
}

static uint32_t
get_u32_be(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8  | (uint32_t)p[3];
}

/*
 * EINTR / 部分書き込みに耐える write。TPM キャラクタデバイスは
 * 1 write = 1 コマンドなので通常は 1 回で書き切れるが安全策。
 */
static int
write_all(int fd, const uint8_t *buf, size_t n)
{
    size_t off;
    ssize_t w;

    off = 0;
    while (off < n) {
        w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

/*
 * off から want バイト読めるかを確認する。読めなければメッセージを出して 0 を返す。
 */
static int
have_room(size_t off, size_t want, size_t len)
{
    if (off + want <= len)
        return 1;
    fprintf(stderr, "応答が途中で切れています (offset=%lu, need=%lu, len=%lu)\n",
            (unsigned long)off, (unsigned long)want, (unsigned long)len);
    return 0;
}

/*
 * TPM2_PCR_Read コマンドの組み立て。
 * 期待バイト列 (SHA-256 / PCR 0..7):
 *   80 01 00 00 00 14 00 00 01 7E 00 00 00 01 00 0B 03 FF 00 00
 * 戻り値はコマンド長 (バイト数)。
 */
static size_t
build_pcr_read_cmd(uint8_t *buf)
{
    size_t off;

    off = 0;

    /* --- コマンドヘッダ --- */
    put_u16_be(buf + off, TPM_ST_NO_SESSIONS);
    off += 2;
    off += 4;                                   /* commandSize は後で埋める */
    put_u32_be(buf + off, TPM_CC_PCR_Read);
    off += 4;

    /* --- パラメータ: TPML_PCR_SELECTION pcrSelectionIn --- */
    put_u32_be(buf + off, 1);                    /* count            */
    off += 4;
    put_u16_be(buf + off, SEL_HASH_ALG);         /* hash             */
    off += 2;
    buf[off] = SEL_SIZEOF_SELECT;                /* sizeofSelect     */
    off += 1;
    memcpy(buf + off, SEL_PCR_BITMAP, SEL_SIZEOF_SELECT);
    off += SEL_SIZEOF_SELECT;                    /* pcrSelect[]      */

    put_u32_be(buf + 2, (uint32_t)off);          /* commandSize を実長で埋める */
    return off;
}

/*
 * デバイス送受信。戻り値は受信バイト数 (>0)、エラー時は -1。
 */
static ssize_t
tpm_transmit(const uint8_t *cmd, size_t cmd_len, uint8_t *resp, size_t resp_cap)
{
    int fd;
    ssize_t r;

    fd = open(TPM_DEVICE, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "open(%s) に失敗: %s\n", TPM_DEVICE, strerror(errno));
        if (errno == EACCES)
            fprintf(stderr, "  -> root 権限、または tss グループへの所属が必要です\n");
        return -1;
    }

    if (write_all(fd, cmd, cmd_len) != 0) {
        fprintf(stderr, "write(%s) に失敗: %s\n", TPM_DEVICE, strerror(errno));
        close(fd);
        return -1;
    }

    do {
        r = read(fd, resp, resp_cap);
    } while (r < 0 && errno == EINTR);

    if (r < 0) {
        fprintf(stderr, "read(%s) に失敗: %s\n", TPM_DEVICE, strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);

    if (r < TPM_HEADER_SIZE) {
        fprintf(stderr, "応答が短すぎます (%ld バイト)\n", (long)r);
        return -1;
    }
    return r;
}

/*
 * 応答パース。TPM2_PCR_Read 応答 (tag = NO_SESSIONS) のレイアウト:
 *   tag(2) responseSize(4) responseCode(4)
 *   UINT32 pcrUpdateCounter
 *   TPML_PCR_SELECTION pcrSelectionOut : count(4){ hash(2) sizeofSelect(1) pcrSelect[] }
 *   TPML_DIGEST        pcrValues       : count(4){ size(2) buffer[size] }
 * 戻り値は 0 = 成功、-1 = 失敗。
 */
static int
parse_pcr_read_resp(const uint8_t *resp, size_t len)
{
    struct pcr_bank {
        uint16_t       hash;
        uint8_t        sizeofSelect;
        const uint8_t *bitmap;
    } sel[16];
    size_t         off;
    uint32_t       responseSize;
    uint32_t       responseCode;
    uint32_t       pcrUpdateCounter;
    uint32_t       sel_count;
    uint32_t       val_count;
    uint32_t       value_idx;
    uint32_t       pcr_index;
    uint32_t       i;
    uint32_t       b;
    uint32_t       byte;
    uint16_t       dsize;
    uint16_t       k;
    int            bit;
    const uint8_t *dbuf;

    off = 0;

    if (!have_room(off, TPM_HEADER_SIZE, len))
        return -1;
    off += 2;                                   /* tag は使わない        */
    responseSize = get_u32_be(resp + off);
    off += 4;
    responseCode = get_u32_be(resp + off);
    off += 4;

    if (responseSize != len)
        fprintf(stderr, "警告: responseSize(%u) と受信長(%lu) が不一致\n",
                responseSize, (unsigned long)len);

    if (responseCode != TPM_RC_SUCCESS) {
        fprintf(stderr, "TPM がエラーを返しました: TPM_RC = 0x%08x\n", responseCode);
        return -1;
    }

    /* pcrUpdateCounter */
    if (!have_room(off, 4, len))
        return -1;
    pcrUpdateCounter = get_u32_be(resp + off);
    off += 4;
    printf("pcrUpdateCounter = %u\n", pcrUpdateCounter);

    /* pcrSelectionOut : 実際に読み出せた PCR の選択 */
    if (!have_room(off, 4, len))
        return -1;
    sel_count = get_u32_be(resp + off);
    off += 4;
    if (sel_count > 16) {
        fprintf(stderr, "pcrSelectionOut.count が想定外に大きい: %u\n", sel_count);
        return -1;
    }
    for (i = 0; i < sel_count; i++) {
        if (!have_room(off, 3, len))
            return -1;
        sel[i].hash = get_u16_be(resp + off);
        off += 2;
        sel[i].sizeofSelect = resp[off];
        off += 1;
        if (!have_room(off, sel[i].sizeofSelect, len))
            return -1;
        sel[i].bitmap = resp + off;
        off += sel[i].sizeofSelect;
    }

    /* pcrValues : ダイジェスト列 (選択ビットが立っている順に並ぶ) */
    if (!have_room(off, 4, len))
        return -1;
    val_count = get_u32_be(resp + off);
    off += 4;

    /*
     * pcrSelectionOut のビットを バンク→バイト→ビット昇順で走査し、
     * 立っているビットごとに pcrValues のダイジェストを 1 個ずつ消費する。
     * (../PCR_Read/PCR_Read.c の print_pcr_values と同じ対応付け)
     */
    value_idx = 0;
    for (b = 0; b < sel_count; b++) {
        for (byte = 0; byte < sel[b].sizeofSelect; byte++) {
            for (bit = 0; bit < 8; bit++) {
                if (!(sel[b].bitmap[byte] & (1 << bit)))
                    continue;

                pcr_index = byte * 8 + bit;

                if (value_idx >= val_count) {
                    fprintf(stderr, "PCR[%u]: 対応するダイジェストがありません\n",
                            pcr_index);
                    continue;
                }

                if (!have_room(off, 2, len))
                    return -1;
                dsize = get_u16_be(resp + off);
                off += 2;
                if (!have_room(off, dsize, len))
                    return -1;
                dbuf = resp + off;
                off += dsize;
                value_idx++;

                printf("PCR[%2u]: ", pcr_index);
                for (k = 0; k < dsize; k++)
                    printf("%02x", dbuf[k]);
                printf("\n");
            }
        }
    }

    if (value_idx != val_count)
        fprintf(stderr, "警告: 選択ビット数(%u) と pcrValues.count(%u) が不一致\n",
                value_idx, val_count);

    return 0;
}

int
main(void)
{
    uint8_t cmd[64];
    uint8_t resp[RESP_BUF_SIZE];
    size_t  cmd_len;
    ssize_t resp_len;

    cmd_len = build_pcr_read_cmd(cmd);

    resp_len = tpm_transmit(cmd, cmd_len, resp, sizeof resp);
    if (resp_len < 0)
        return 1;

    if (parse_pcr_read_resp(resp, (size_t)resp_len) != 0)
        return 1;

    return 0;
}
