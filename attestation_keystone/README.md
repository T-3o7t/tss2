# attestation_keystone — Keystone の QEMU を Attester にしたアテステーションのテスト

`../attestation_p550` と同じく、Verifier と Attester を別のプログラムに分け、受け渡しはディレクトリ単位のファイルで行います。
- Verifier:この WSL で動かします。
- Attester:`~/github/keystone`(generic、64 bit)の QEMU ゲストで動かします。

p550 版の流れ(EK・AK、ActivateCredential、Quote、イベントログ)に、**TEE(Keystone の enclave)とのやり取り**を足しています。
1. ActivateCredential で取り出した secret を enclave に渡す。
2. enclave の report(SM の署名付き)を受け取る。
3. そのハッシュを PCR16 に記録して Quote する。

設計は `../attestation_optee` と同じで、違うのは TEE の部分だけです(`common/tee.h` は共通)。

## TEE とのやり取り

```
Verifier(WSL)                    QEMU ゲスト: tss2-attester(host)     enclave(eapp)
 credential(S を EK・AK に束縛) ─▶ ActivateCredential → S
 nonce_T                          ─▶ OCALL_GET_INPUT: S・nonce_T・Name ─▶ tag = HMAC(S, ラベル‖nonce_T‖Name)
                                                                         rd  = SHA-256(ラベル‖nonce_T‖Name‖tag)
                                                                         attest_enclave(rd) → SM 署名付き report
                                     ◀──── OCALL_PUT_RESULT: tag、report(2048B)
                                     PCR16 ← extend(SHA-256(report))、Quote(nonce1)
 検証 ◀────────────────────────── act_*.rc、tee_report.bin、tee_tag.bin、quote
```

- report の署名は2段です。dev 鍵が SM に署名し、SM 鍵が enclave(測定値と data = rd)に署名します。
  - 署名は SHA3-512 を使う Ed25519 の変種です。OpenSSL では検証できないので、Keystone SDK 由来の検証コードを `third_party/keystone-crypto/` に同梱しています(riv からコピー)。
- **限界**:S は信頼しない host(Linux)を通って enclave に届くので、host は S を見ることができます。tag で分かるのは、S が enclave に届いたことと、その report と同じ実行で使われたことまでです。
- QEMU の SM の dev 鍵は、Keystone SDK に入っている公開のテスト鍵です(`sdk/include/verifier/test_dev_key.h`)。T2 で確かめられるのは「このテスト鍵の SM が署名した」ことまでです。

## ファイル

```
attestation_keystone/
├── README.md・Makefile
├── compile_flags.txt     clangd(nvim など)がヘッダを見つけるための -I。Makefile と合わせる
├── CMakeLists.txt        keystone の examples としてビルドするためのもの
├── build-keystone.sh     enclave と attester をビルドして build/ に置く
├── run-keystone.sh       QEMU で 4 ステップを実行する
├── common/               Attester・enclave・Verifier で使う(OpenSSL を使わない)
├── attester/             QEMU ゲスト(host)で動かす Attester
├── eapp/                 enclave
├── verifier/             WSL で動かす Verifier
├── tools/                enclave の測定値を計算するツール
├── third_party/          Keystone の署名の検証コード
├── bin/                  WSL 用の実行ファイル(make が作る。git の管理外)
├── build/                ゲスト用の成果物と .o(git の管理外)
└── results/              実行結果(git の管理外)
```

| ファイル | 動かす場所 | 内容 |
|---|---|---|
| `common/tee.h`・`common/keystone_tee.h` | 共通 | tag・rd の計算の決まり。ocall の ID、受け渡しの構造体、report の並び |
| `common/` の `xfer.c`・`report.c`・`common.c`・`keycheck.c`・`sha256.c` | 共通 | ファイルの受け渡し、結果の表示、EK・AK の属性の検査、SHA-256・HMAC |
| `attester/att_main.c` + `attester.c` | ゲスト(host) | attester 本体。OpenSSL は使わない |
| `attester/tee_keystone.cpp` | ゲスト(host) | TEE の口(`tee_backend.h`)の Keystone 実装。enclave を起動して ocall でやり取りする |
| `eapp/tee_attest.c` + `common/sha256.c` | enclave | tag・rd の計算と `attest_enclave`。libc は使わない |
| `verifier/vf_main.c` + `verifier.c`・`makecred.c`・`ekcert.c`・`eventlog.c`・`flow.c` | WSL | Verifier |
| `verifier/tv_keystone.c` + `third_party/keystone-crypto/` | WSL | report の検証(`tee_verify.h`)の Keystone 実装 |
| `tools/measure_keystone.c` | WSL | enclave の測定値をビルド成果物から計算する(riv からコピー) |

## ビルドと実行

```sh
make                  # bin/verifier と bin/measure-keystone(WSL)
./build-keystone.sh   # enclave と attester をビルドして build/ に置く
./run-keystone.sh     # QEMU を起動し、転送・4 ステップ・後片付けまで行う
```

- **`build-keystone.sh`**
  - **keystone のツリーに書き込みます。** 書き込むのは次の2か所だけで、どちらも keystone の `feature/tani/test-program` ブランチにコミットしてあります。
    - `examples/tss2-attest/`(このディレクトリの `CMakeLists.txt`・`eapp/`・`common/`・`attester/` のコピー。毎回作り直す)
    - `examples/CMakeLists.txt` の末尾の、マーカー付きの読み込みの行(ディレクトリが無ければ読み込まない)
  - keystone の master には書き込みません。master をチェックアウトしていると止まります。
  - ソースを変えて実行したら、keystone 側で `examples/tss2-attest/` の差分をブランチにコミットします。
  - `BUILDROOT_TARGET=keystone-examples-rebuild make` で examples をビルドし直します。rootfs のイメージは作り直しません。
  - 作るもの:
    - `build/` の `tss2-attester`、`tee-attest-eapp`、`eyrie-rt`、`loader.bin`
    - `build/enclave.refv`(T3 の Reference Value)
    - `build/sm-pubkey.hex`(QEMU の SM のテスト鍵)
- **`run-keystone.sh`**
  - QEMU と swtpm が動いていなければ起動し、最後に止めます。
  - 起動方法は keystone の `make run` と同じで、swtpm は `/tmp/emulated_tpm` に置きます。
  - ゲストには rootfs に入っている root の鍵(`target/root/.ssh/id-rsa`)で入るので、パスワードは要りません。
  - `modprobe keystone-driver` のあと、4 つのファイルを `/root/tss2-attest/` に送ります。
  - 結果は `results/keystone-日時/` に残します。
  - 環境変数:`KEYSTONE_DIR`、`KEYSTONE_PORT`(9821)、`TPM_DIR`、`BOOT_TIMEOUT`、`ATTESTER_ARGS`、`VERIFIER_ARGS`

手で動かす場合:

```sh
ゲスト$ ./tss2-attester --tcti device:/dev/tpmrm0 --tee . keys keys/
WSL$    bin/verifier challenge keys/ chal/ --state st/ \
            --sm-pubkey build/sm-pubkey.hex --enclave-ref build/enclave.refv
ゲスト$ ./tss2-attester --tcti device:/dev/tpmrm0 --tee . respond chal/ resp/
WSL$    bin/verifier verify resp/ --state st/
```

`--tee DIR` は、`tee-attest-eapp`・`eyrie-rt`・`loader.bin` のあるディレクトリです。

## テスト項目

K・C・Q・N1〜N4・E・L 群は `../attestation_p550` と同じです。T 群と N5〜N8 は `../attestation_optee` と同じ意味で、TEE ごとの中身は次のとおりです。

| ID | Keystone での中身 |
|---|---|
| T0 | attester:enclave のファイルと `/dev/keystone_enclave` がある。verifier:`--sm-pubkey` を読める |
| T1 | enclave が tag と report を返した |
| T2 | report の dev_public_key が `--sm-pubkey` と一致し、SM の署名・enclave の署名がどちらも正しい |
| T3 | enclave の測定値(SHA3-512)が `enclave.refv` と一致する(`--enclave-ref` が無ければ SKIP) |
| T4〜T6、N5〜N8 | `../attestation_optee/README.md` を参照(rd は report の data に入る) |

## 注意

- **enclave は `-Wl,--no-relax` でリンクします。** eyrie は gp を設定しません。リンカが静的変数への参照を gp 相対に置き換えると、enclave の中でページフォルトになります(`[runtime] page fault ... scause: 0xd`)。
- `common/` と `attester/` は、keystone の SDK より先に探すようにしています(`CMakeLists.txt`)。SDK の `include/host` にも `common.h` があるためです。
- `TPM_DIR` を変えるときは、短いパスにします。QEMU は 108 バイト以上の UNIX ソケットのパスを受け付けません。
- `build-keystone.sh` を実行すると、keystone の opensbi なども作り直されることがあります。その場合でも T3 は、そのとき集めた eapp・eyrie-rt・loader.bin から計算するので一致します。
- このツリーの Linux にはイベントログが渡っていないので、L 群は SKIP になります(U-Boot は TPM に measured boot をしている)。

## 動作確認(2026-11-16)

- **`./run-keystone.sh`(QEMU)**:verify は **PASS 28 / FAIL 0 / SKIP 1**。
  - SKIP は L 群(イベントログが無い)。E 群は challenge で SKIP(swtpm に EK 証明書が無い)。
  - 記録:`results/keystone-20261116-091305/`(git の管理外)
- **保存した結果を書き換えて、不合格になることを確かめた。**
  - report を消すと、T1 と Q8 が不合格。
  - Reference Value を変えると、T3 が不合格。
  - tag を変えると、T4・T5 が不合格。
  - 別の SM 鍵を指定すると、T2・T6 が不合格。
