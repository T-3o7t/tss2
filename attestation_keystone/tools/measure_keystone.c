/*
 * ~/github/riv の tools/measure-keystone/measure_keystone.c をそのままコピーしたもの。
 * 文中の verifier・doc/ は riv のものを指す。
 *
 * measure_keystone.c — Keystone enclave測定値(SHA3-512)をビルド成果物から
 * 再現するホスト側ツール。
 *
 * 設計: doc/design/ref-values-provisioning.md(Keystoneの測定値は
 * デバイス実測に依らずビルド成果物から計算する)、doc/design/wasm-ta.md
 * 「Reference Values」。
 *
 * SM(sm/src/attest.c validate_and_hash_epm)とSDK
 * (sdk/src/host/Enclave.cpp Enclave::measure)が行う計算をそのまま写す:
 *
 *   sizes[3] = { PAGE_UP(loader), PAGE_UP(runtime), PAGE_UP(eapp) }
 *              (各uintptr_t=8B、ホストのネイティブ=リトルエンディアン。
 *               SMではEPM上の各区間長 runtime-loader 等に相当)
 *   H = SHA3-512( sizes ∥ pages(loader) ∥ pages(runtime) ∥ pages(eapp) )
 *   pages(f) = fを4KiBページ単位で並べ、末尾ページはゼロ埋め
 *              (SDK copyFile がEPMへ書く形。ELFは解釈せずファイル全体を置く)
 *
 * 本フォーク(loader.bin方式)のSM測定はこの3ファイルのページのみを覆い、
 * ロードパラメータ(free/untrustedサイズ)は含まない(2026-09-02実測)。
 * ファイルの並び順は Enclave::init のコピー順(loader → runtime → eapp)。
 *
 * 使い方:
 *   measure-keystone EAPP RUNTIME LOADER            # hex128を標準出力へ
 *   measure-keystone EAPP RUNTIME LOADER --check REFV
 *          # REFV(hex128。空白・改行可)と比較し、一致なら0、不一致なら1
 *
 * 出力形式は riv-verifier --enclave-ref がそのまま読めるhex128。
 * SHA3の実装は verifier/third_party/keystone-crypto/sha3.c(SDK同一)。
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/sha3.h"

#define PAGE_SIZE 4096u
#define MDSIZE 64

static uint8_t *read_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long n;

    if (!f) {
        perror(path);
        exit(1);
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) {
        fprintf(stderr, "measure-keystone: 空のファイル: %s\n", path);
        exit(1);
    }
    buf = malloc((size_t)n);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "measure-keystone: 読み込み失敗: %s\n", path);
        exit(1);
    }
    fclose(f);
    *len_out = (size_t)n;
    return buf;
}

static uint64_t page_up(size_t n)
{
    return ((uint64_t)n + PAGE_SIZE - 1) & ~(uint64_t)(PAGE_SIZE - 1);
}

/* SDK measureElfFile / copyFile と同じ: ページ単位、末尾はゼロ埋め */
static void extend_pages(sha3_ctx_t *ctx, const uint8_t *p, size_t len)
{
    uint8_t page[PAGE_SIZE];
    size_t off;

    for (off = 0; off < len; off += PAGE_SIZE) {
        size_t n = len - off;

        if (n >= PAGE_SIZE) {
            sha3_update(ctx, p + off, PAGE_SIZE);
        } else {
            memset(page, 0, sizeof(page));
            memcpy(page, p + off, n);
            sha3_update(ctx, page, PAGE_SIZE);
        }
    }
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int load_refv(const char *path, uint8_t out[MDSIZE])
{
    FILE *f = fopen(path, "r");
    size_t n = 0;
    int c, hi = -1;

    if (!f) {
        perror(path);
        return -1;
    }
    while ((c = fgetc(f)) != EOF) {
        int v;

        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
            continue;
        v = hexval(c);
        if (v < 0 || n >= MDSIZE) {
            fclose(f);
            return -1;
        }
        if (hi < 0) {
            hi = v;
        } else {
            out[n++] = (uint8_t)(hi << 4 | v);
            hi = -1;
        }
    }
    fclose(f);
    return (n == MDSIZE && hi < 0) ? 0 : -1;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: measure-keystone EAPP RUNTIME LOADER [--check REFV]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *paths[3] = {NULL, NULL, NULL}, *check = NULL;
    uint8_t *files[3];
    size_t lens[3];
    uint64_t sizes[3];
    sha3_ctx_t ctx;
    uint8_t md[MDSIZE];
    int i, npath = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--check") && i + 1 < argc)
            check = argv[++i];
        else if (npath < 3)
            paths[npath++] = argv[i];
        else
            usage();
    }
    if (npath != 3)
        usage();

    /* 引数順は verifier --enclave-ref の運用に合わせ eapp, runtime, loader
     * (SDK Enclave::measure と同じ)。ハッシュ順は loader → runtime → eapp */
    for (i = 0; i < 3; i++)
        files[i] = read_file(paths[i], &lens[i]);
    sizes[0] = page_up(lens[2]); /* loader */
    sizes[1] = page_up(lens[1]); /* runtime */
    sizes[2] = page_up(lens[0]); /* eapp */

    sha3_init(&ctx, MDSIZE);
    sha3_update(&ctx, sizes, sizeof(sizes)); /* ネイティブ(LE)表現 */
    extend_pages(&ctx, files[2], lens[2]);
    extend_pages(&ctx, files[1], lens[1]);
    extend_pages(&ctx, files[0], lens[0]);
    sha3_final(md, &ctx);

    for (i = 0; i < MDSIZE; i++)
        printf("%02x", md[i]);
    printf("\n");

    if (check) {
        uint8_t ref[MDSIZE];

        if (load_refv(check, ref) < 0) {
            fprintf(stderr, "measure-keystone: refvが不正: %s\n", check);
            return 2;
        }
        if (memcmp(md, ref, MDSIZE) != 0) {
            fprintf(stderr, "measure-keystone: 不一致 (%s)\n", check);
            return 1;
        }
        fprintf(stderr, "measure-keystone: 一致 (%s)\n", check);
    }
    return 0;
}
