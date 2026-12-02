/*
 * event log の計測値から PCR4 の値を再計算するプログラム (OpenSSL版)
 *
 * PCR extend の定義:
 *     PCR_new = SHA-256( PCR_old || value )
 *
 * PCR4 の初期値を 0 (32バイト) とし、次の4つの値をこの順番で extend する。
 *     1. event log の EventNum 9 のダイジェスト (ソースに記述)
 *     2. event log の EventNum 13 のダイジェスト (ソースに記述)
 *     3. event log の EventNum 20 のダイジェスト (ソースに記述)
 *     4. 引数で与えた値 (EventNum 23 のダイジェストの代わり)
 * 4つ目には、PE_Image_Hash で計算した PE ファイルのハッシュ値を与える。
 * 初期値、各値を extend した後の値、最後の PCR4 の値を16進で表示する。
 * 最後の値は、TPM から読み出した PCR4 の値と比べる。
 *
 * SHA-256 の計算には OpenSSL の libcrypto を使用する。
 *
 * 必要パッケージ (Ubuntu/Debianの場合):
 *     sudo apt-get install libssl-dev
 *
 * ビルド:
 *     make
 *     (または gcc -O2 -o PCR_Recalc PCR_Recalc.c -lcrypto)
 *
 * 実行例:
 *     ./PCR_Recalc <PE_Image_Hash で計算したハッシュ値 (64文字の16進)>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>

#define PCR_SIZE     32   /* SHA-256のダイジェストサイズ (バイト) */
#define HEX_STR_LEN  64   /* 32バイトを16進文字列にした時の長さ */

/* 16進文字列(64文字)をバイト列(32バイト)に変換する */
static int hex_to_bytes(const char *hex, unsigned char *bytes, size_t bytes_len)
{
    if (strlen(hex) != bytes_len * 2) {
        return -1;
    }
    for (size_t i = 0; i < bytes_len; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1) {
            return -1;
        }
        bytes[i] = (unsigned char)byte;
    }
    return 0;
}

/* バイト列を16進文字列として表示する */
static void print_hex(const unsigned char *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

/*
 * PCR extend 処理本体
 *   pcr   : 現在のPCR値 (32バイト、更新後の値もここに書き戻される)
 *   value : extend する値 (32バイト)
 *
 *   PCR_new = SHA256(PCR_old || value)
 */
static void pcr_extend(unsigned char *pcr, const unsigned char *value)
{
    unsigned char buf[PCR_SIZE * 2];

    memcpy(buf, pcr, PCR_SIZE);
    memcpy(buf + PCR_SIZE, value, PCR_SIZE);

    /* OpenSSLのSHA256()関数でハッシュ計算し、結果をpcrに書き戻す */
    SHA256(buf, sizeof(buf), pcr);
}

int main(int argc, char *argv[])
{
	char *bin[4] = {
			"34bd807d04c406942d2ad129a3b1cbf989f9f7a8b9c010da70a4c781de633279", //EventNum9  Digest
			"3d6772b4f84ed47595d72a2c4c5ffd15f5bb72c7507fe26f2aaee2c69d5633ba", //EventNum13 Digest
			"df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119", //EventNum20 Digest
//			"3319f2a64873c0e7e0da3aadb1d8d3add1558be2d99d89c3d8a048986cdbfff7"  //EventNum23 Digest
			argv[1]
			};

	if (argc != 2) {
        fprintf(stderr, "使い方: %s 'PE_IMAGE_HASH'\n", argv[0]);
        return 1;
    }
    /* PCRの初期値は0で初期化 (TPMのリセット直後の状態を想定) */
    unsigned char pcr[PCR_SIZE] = {0};
    unsigned char values[4][PCR_SIZE];
    const char *labels[4] = {"EventNum 9", "EventNum 13", "EventNum 20", "EventNum 23"};

    /* ソースに書いた3つの値と引数の値(各64文字の16進文字列)をバイト列に変換 */
    for (int i = 0; i < 4; i++) {
        if (strlen(bin[i]) != HEX_STR_LEN) {
            fprintf(stderr, "エラー: %s は %d 文字の16進文字列である必要があります (実際: %zu文字)\n",
                    labels[i], HEX_STR_LEN, strlen(bin[i]));
            return 1;
        }
        if (hex_to_bytes(bin[i], values[i], PCR_SIZE) != 0) {
            fprintf(stderr, "エラー: %s の16進文字列が不正です\n", labels[i]);
            return 1;
        }
    }

    printf("PCR[4]       : ");
    print_hex(pcr, PCR_SIZE);

    /* EventNum 9、13、20、引数の値(EventNum 23 の代わり)の順に extend を実行 */
    for (int i = 0; i < 4; i++) {
        pcr_extend(pcr, values[i]);
        printf("%s をextend後     : ", labels[i]);
        print_hex(pcr, PCR_SIZE);
    }

    printf("\nPCR[4]        : ");
    print_hex(pcr, PCR_SIZE);

    return 0;
}
