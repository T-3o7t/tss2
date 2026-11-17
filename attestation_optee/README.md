# attestation_optee — OP-TEE の QEMU を Attester にしたアテステーションのテスト

`../attestation_p550` と同じく、Verifier と Attester を別のプログラムに分け、受け渡しはディレクトリ単位のファイルで行います。
- Verifier:この WSL で動かします。
- Attester:`~/github/buildroot_optee`(`qemu_riscv64_virt_optee_tpm`)の QEMU ゲストで動かします。

p550 版の流れ(EK・AK、ActivateCredential、Quote、イベントログ)に、**TEE(OP-TEE の TA)とのやり取り**を足しています。
1. ActivateCredential で取り出した secret を TA に渡す。
2. TA のレポート(attestation PTA の署名付き)を受け取る。
3. そのハッシュを PCR16 に記録して Quote する。

## TEE とのやり取り

```
Verifier(WSL)                    QEMU ゲスト: attester(REE)            TA(OP-TEE)
 credential(S を EK・AK に束縛) ─▶ ActivateCredential → S
 nonce_T                          ─▶ S・nonce_T・AK の Name ───────────▶ tag = HMAC(S, ラベル‖nonce_T‖Name)
                                                                         rd  = SHA-256(ラベル‖nonce_T‖Name‖tag)
                                                                         PTA: digest(TA)、sig(rd‖digest)
                                     ◀───────────── tag、レポート = rd‖digest‖sig
                                     PCR16 ← extend(SHA-256(レポート))、Quote(nonce1)
 検証 ◀────────────────────────── act_*.rc、tee_report.bin、tee_tag.bin、quote、イベントログ
```

- **TEE のレポートを Quote に束縛する**:PCR16 に SHA-256(レポート) を記録し、AK で Quote します。AK は ActivateCredential で EK と同じ TPM にあると確かめた鍵です。そのため、Quote によって「この TPM のある機械で、このレポートが作られた」ことを示せます(T6)。
- **credential を TEE に渡す**:S を知っているのは Verifier と TPM だけです。TA が S で計算した tag が合えば、S が TA に届いたことが分かります(T5)。tag は rd に入り、rd は PTA の署名の対象です。そのため、tag はこの TA の実行で計算されたものだと確かめられます(T4)。
- 計算の決まりは `common/tee.h` にあります。Verifier は tag と rd を OpenSSL で独立に計算し直します。

**限界**:S は信頼しない REE(Linux の attester)を通って TA に届くので、REE は S を見ることができます。tag で分かるのは、S が TA に届いたことと、そのレポートと同じ実行で使われたことまでです。

## ファイル

```
attestation_optee/
├── README.md・Makefile
├── compile_flags.txt     clangd(nvim など)がヘッダを見つけるための -I。Makefile と合わせる
├── build-optee.sh        TA と attester をクロスビルドして build/ に置く
├── run-optee.sh          QEMU で 4 ステップを実行する
├── run-fake-swtpm.sh     swtpm と偽の TEE で 4 ステップを実行する(make run)
├── common/               Attester と Verifier の両方で使う(OpenSSL を使わない)
├── attester/             QEMU ゲストで動かす Attester
├── verifier/             WSL で動かす Verifier
├── ta/                   OP-TEE の TA
├── bin/                  WSL 用の実行ファイル(make が作る。git の管理外)
├── build/                ゲスト用の成果物と .o(git の管理外)
└── results/              実行結果(git の管理外)
```

| ファイル | 動かす場所 | 内容 |
|---|---|---|
| `common/tee.h` | 共通 | tag・rd の計算の決まり、受け渡しのファイル名 |
| `common/` の `xfer.c`・`report.c`・`common.c`・`keycheck.c`・`sha256.c` | 共通 | ファイルの受け渡し、結果の表示、EK・AK の属性の検査、SHA-256・HMAC |
| `attester/att_main.c` + `attester.c` | ゲスト | attester 本体。OpenSSL は使わない |
| `attester/tee_optee.c` | ゲスト | TEE の口(`tee_backend.h`)の OP-TEE 実装。libteec で TA を呼ぶ |
| `attester/tee_fake.c` | WSL | TA と PTA の真似。`make run`(swtpm での確認)専用 |
| `ta/` | ゲスト(OP-TEE) | TA。HMAC・SHA-256 は GP の API、レポートは attestation PTA |
| `verifier/vf_main.c` + `verifier.c`・`makecred.c`・`ekcert.c`・`eventlog.c`・`flow.c` | WSL | Verifier |
| `verifier/tv_optee.c` | WSL | TEE のレポートの検証(`tee_verify.h`)の OP-TEE 実装 |

- `p550` から次のように変えました。
  - EK・AK の属性の検査を `keycheck.c` に分けた(Attester から OpenSSL を外すため)。
  - Q8 の期待値を、固定のラベルでなく TEE のレポートから計算するようにした。

## ビルドと実行

```sh
make                # bin/verifier(WSL)
make run            # swtpm と偽の TEE で 4 ステップを確かめる(QEMU 不要)
./build-optee.sh    # TA と attester をクロスビルドして build/ に置く
./run-optee.sh      # QEMU を起動し、転送・4 ステップ・後片付けまで行う
```

- **`build-optee.sh`**:buildroot_optee の TA devkit とツールチェーン・sysroot を使います。buildroot_optee には書き込みません。
  - 作るもの:`build/<UUID>.ta`、`build/attester`、`build/ta.refv`
  - `ta.refv` は .ta の署名付きヘッダの digest で、T3 の Reference Value です。
  - optee_os に attestation PTA(`CFG_ATTESTATION_PTA=y`)が組み込まれていなければ止まります。
- **`run-optee.sh`**
  - QEMU と swtpm が動いていなければ起動し、最後に止めます。動いていれば、それを使います。
  - 起動には `board/qemu/riscv64-virt-optee-tpm/run-qemu.sh` を使い、swtpm は `/tmp/emulated_tpm_optee` に置きます。
  - ゲストには root / `sifive` で入ります。パスワードは `SSH_ASKPASS` で渡すので、入力は要りません。
  - TA は `/lib/optee_armtz/` に、attester は `/root/tss2-attest/` に置きます。
  - 結果は `results/optee-日時/` に残します(`keys/`・`chal/`・`st/`・`resp/`・`log.txt`・`qemu.log`)。
  - 環境変数:`OPTEE_BUILDROOT_DIR`、`SSH_PORT`(2200)、`GUEST_PASS`、`TPM_DIR`、`BOOT_TIMEOUT`、`ATTESTER_ARGS`、`VERIFIER_ARGS`

手で動かす場合:

```sh
ゲスト$ ./attester --tcti device:/dev/tpmrm0 keys keys/
WSL$    bin/verifier challenge keys/ chal/ --state st/ --ta-ref build/ta.refv
ゲスト$ ./attester --tcti device:/dev/tpmrm0 respond chal/ resp/
WSL$    bin/verifier verify resp/ --state st/
```

## テスト項目

K・C・Q・N1〜N4・E・L 群は `../attestation_p550` と同じです。増えた項目は次のとおりです。

| ID | どちらで | 内容 |
|---|---|---|
| T0 | attester keys / verifier challenge | TA を開け、attestation PTA の公開鍵を取り出せる(Verifier では読める) |
| T1 | attester respond / verifier verify | TA がレポートと tag を返した |
| T2 | verify | レポートの署名(PTA の RSA-PSS、対象は rd ‖ digest)を検証できる |
| T3 | verify | TA の digest が `ta.refv` と一致する(`--ta-ref` が無ければ SKIP) |
| T4 | verify | レポートの rd が、nonce_T・AK の Name・tag から計算した値と一致する(新しさと AK への束縛) |
| T5 | verify | tag が、Verifier の secret から計算した値と一致する(credential が TA に届いた) |
| T6 | verify | Quote の PCR16 が、署名を確かめたレポートのハッシュに一致する(TPM と TEE の束縛) |
| N5 | verify | レポートを1bit改ざんすると T2 が不合格 |
| N6 | verify | 別の secret で計算した tag は一致しない |
| N7 | verify | 別のレポートに差し替えると、PCR16 の照合だけが不合格 |
| N8 | verify | 新しい nonce_T で計算した rd とは一致しない(古いレポートの再送) |

- PTA の鍵はデバイスの中で作られ、`keys` のときに受け取ります。製造元の証明書は無いので、初めて受け取った鍵を信じます(TOFU)。
- PTA の鍵は secure storage(rootfs の `/data/tee`)にあります。`sdcard.img` を作り直すと鍵も変わります。

## 動作確認(2026-11-16)

- **`make run`(swtpm と偽の TEE)**:PASS 28 / FAIL 0 / SKIP 1。SKIP はイベントログが無いため(L 群)。
- **`./run-optee.sh`(QEMU)**:verify は **PASS 30 / FAIL 0 / SKIP 0** で、L1・L2 も合格。
  - E 群は challenge で SKIP(swtpm に EK 証明書が無い)。
  - ゲストは起動から 16 秒で ssh につながった。
  - 記録:`results/optee-20261116-090721/`(git の管理外)
