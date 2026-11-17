# attestation_p550 — 実機(P550)で行うアテステーションのテスト

`../attestation` の `attest_flow` は、Attester と Verifier を1つのプロセスで動かし、swtpm で確かめるものです。
このディレクトリは、それと同じテストを実機の TPM(P550 など)で行えるように、Attester と Verifier を**別のプログラムに分けた**ものです。

- 受け渡しは**ディレクトリ単位のファイル**で行い、scp などでマシン間をコピーします。
- Verifier は TPM を使わないので、TPM の無いマシンでも動きます。

| ディレクトリ | 中身 |
|---|---|
| `common/` | 両方で使う:`report.c`(結果の表示)、`xfer.c`(受け渡しファイル) |
| `attester/` | `att_main.c` + `attester.c`(TPM を操作する) |
| `verifier/` | `vf_main.c` + `verifier.c`、`makecred.c`、`ekcert.c`(EK 証明書)、`eventlog.c`(イベントログ)、`flow.c`(PCR の選択、測定値、Q・N 群の判定) |
| `bin/`・`build/` | `make` が作る実行ファイルと `.o`(git の管理外) |
| `compile_flags.txt` | clangd(nvim など)がヘッダを見つけるための `-I`。Makefile の `CFLAGS` と合わせる |
| `results/`・`reports/` | `run-p550.sh` の結果(`results/` は git の管理外、残したいものを `reports/` に置く) |

| プログラム | 動かす場所 | ソース |
|---|---|---|
| `bin/attester` | TPM のある実機 | `attester/`、`common/`、`verifier/` の `verifier.c`・`makecred.c`・`flow.c`・`ekcert.c`(EK・AK の検査と Quote の準備に使う) |
| `bin/verifier` | どこでもよい | `verifier/`、`common/` |

`attester/attester.[ch]`・`verifier/verifier.[ch]`・`verifier/makecred.[ch]` は、`../attestation` のものをもとにしています。
`attester.[ch]` には、永続鍵と NV を扱う関数を追加しています。

## ビルド

```sh
sudo apt-get install -y libtss2-dev libssl-dev   # swtpm は make run を使う場合だけ必要
make            # bin/attester と bin/verifier
make run        # 使い捨ての swtpm 1台で、下の手順を順に実行する(./run-split-swtpm.sh)
```

## 手順

```sh
P550$ bin/attester probe                       # TPM にある永続鍵・NV を調べる(書き込みはしない)
P550$ bin/attester keys keys/                  # EK・AK を用意し、公開鍵と EK 証明書を書き出す
      (keys/ を Verifier のマシンへコピー)
VF$   bin/verifier challenge keys/ chal/ --state st/ [--ca 製造元のCA.pem]
      (chal/ を P550 へコピー。st/ は Verifier の手元に残す)
P550$ sudo bin/attester respond chal/ resp/    # イベントログの読み出しに root が必要
      (resp/ を Verifier のマシンへコピー)
VF$   bin/verifier verify resp/ --state st/
```

- 実機の TPM は `--tcti device:/dev/tpmrm0` で指定します。省略すると tctildr の既定のものを使います。
- 終了コードは、全項目合格なら 0、不合格があれば 1、引数の誤りやファイル・TPM を扱えない場合は 2 です。

## WSL から P550 を操作して一度に実行する(`run-p550.sh`)

WSL(Verifier)から SSH で P550(Attester)を操作し、上の手順を1本のスクリプトでまとめて実行します。
スクリプトは次のことを行います。
- P550 へのソースの転送(`Makefile`・`common/`・`attester/`・`verifier/`)とビルド(`make bin/attester`)
- ファイルの行き来(scp)
- 4ステップの実行

```sh
./run-p550.sh user@p550のホスト名かIP
VERIFIER_ARGS="--ca infineon-root.pem --ca infineon-int.pem" ./run-p550.sh user@host   # E3 も確かめる
ATTESTER_ARGS="--ak-handle 0x81000100" ./run-p550.sh user@host                       # 既存の AK を使う
```

- **パスワードを入力する回数**
  - SSH は1回です。ControlMaster で接続を1本にまとめています。
  - P550 の sudo は2回です。1回目は probe と keys、2回目は respond のときです。
- **環境変数**
  - `P550_DIR`:P550 側の作業ディレクトリ(既定 `attestation_p550`、ホームからの相対パス)
  - `TCTI`:P550 の TPM(既定 `device:/dev/tpmrm0`)
  - `ATTESTER_ARGS`:attester に足すオプション
  - `VERIFIER_ARGS`:verifier challenge に足すオプション
- **結果の置き場所**:`results/p550-日時/` に `keys/`・`chal/`・`st/`・`resp/` と、全出力のログ `log.txt` を残します。`results/` は git の管理外です。
- **途中で止まる場合**:SSH で接続できない、ビルドに失敗する、`/dev/tpmrm0` が無い、keys・respond の出力が無い、のいずれかのときは、そこで止まります。終了コードは 2 です。
- **不合格がある場合**:不合格があっても最後まで実行し、終了コードは 1 になります。最後に、ステップごとの終了コードの一覧を表示します。
- **実行する場所**:パスワードを入力するので、自分の端末で実行してください。Claude Code からは `! ./run-p550.sh user@host` でも実行できます。

## 鍵の選び方(EK・IAK が既にあるか分からない場合)

`attester probe` で、TPM に何があるかと、このプログラムがどの鍵を使うかを確認できます。

| 鍵 | 既にある場合 | 無い場合 |
|---|---|---|
| EK | `--ek-handle`(既定 `0x81010002`)に ECC P-256 の EK があれば、それを使う | L-2 テンプレートで primary key として作る |
| AK / IAK | `--ak-handle 0x81xxxxxx` を指定すると、その永続鍵を使う。ECC P-256 の restricted 署名鍵で、userWithAuth があるものに限る | owner 階層に primary key として作る |
| EK 証明書 | NV `0x01C0000A`(ECC P-256)から読む | E 群を SKIP にする |

- primary key は同じ TPM では毎回同じ鍵になります。そのため、`keys` と `respond` でそれぞれ作り直しても同じ AK になり、TPM に何も残しません。
- TPM に書き込むのは `--persist` を付けたときだけです。作った EK を `0x81010002` に、AK を `0x81000100`(`--ak-handle` を指定していればそこ)に永続化します。ハンドルがすでに使われていれば、何もしません。
- RSA の EK・IAK には対応していません。MakeCredential と Quote の検証が ECC だけのためです。probe の表示で「使えない」と出ます。

## 受け渡すファイル

| ディレクトリ | 向き | 中身 |
|---|---|---|
| `keys/` | Attester → Verifier | `ek.pub`、`ak.pub`、`ak.name`、`ek_cert.der`(あれば)、`info.txt` |
| `chal/` | Verifier → Attester | `cred_{ok,badname,badhmac,badek}.{blob,secret}`、`nonce1.bin`、`nonce2.bin` |
| `st/` | Verifier の手元だけ | credential の平文、nonce、`ak.pub`、`ak.name` |
| `resp/` | Attester → Verifier | `ak.name`、`act_*.rc`、`act_ok.bin`、`quote{1,2}.{attest,sig}`、`pcrs{1,2}.bin`、`eventlog.bin`(読めた場合) |

TPM の構造体は tss2-mu でマーシャルした形(TPM のワイヤ形式)で保存しているので、アーキテクチャが違うマシン(RISC-V と x86)の間でもそのまま受け渡せます。

## テスト項目

K・C・Q・N 群は `../attestation` の attest_flow と同じ内容です(`../attestation/README.md` を参照)。
Attester が TPM の操作結果をファイルで返し、Verifier が判定します。分離版で増えた項目は次のとおりです。

| ID | どちらで | 内容 |
|---|---|---|
| K6 | verifier verify | respond の AK の Name が keys のときと同じ(途中で TPM2_Clear などをしていない) |
| Q1b | attester respond | N4 用に、測定値を変えて2回目の Quote ができる |
| E1 | verifier challenge | EK 証明書を X.509 として解析できる |
| E2 | verifier challenge | 証明書の公開鍵が EK と一致する |
| E3 | verifier challenge | `--ca` / `--ca-dir` で指定した製造元の CA で、証明書チェーンを検証できる。指定が無ければ SKIP |
| L1 | verifier verify | イベントログ(TCG2 crypto-agile 形式)を解析できる。ログが無ければ L 群を SKIP |
| L2 | verifier verify | ログをリプレイした PCR0〜7 が、Quote で署名された PCR0〜7 と一致する |

## 実機での注意

- **PCR16 をリセットします。** 実機で動かすと、ほかのツールが PCR16 に記録していた値は消えます。
- **TPM の階層のパスワードは空であることを前提にしています。** owner・endorsement の認可値を設定している TPM では、K1・K2 や `--persist` が失敗します。
- **イベントログはファームウェアが measured boot をしている場合だけあります。** 置き場所は `/sys/kernel/security/tpm0/binary_bios_measurements` です。RISC-V の P550 では、ファームウェアが TCG2 のログを作らない可能性が高く、その場合は L 群が SKIP になります。別の場所にあれば `--eventlog PATH` で指定します。
- **E3 には製造元の CA 証明書が必要です。** CA 証明書は TPM の製造元(Infineon など)が公開しています。中間 CA とルート CA を `--ca` で両方渡します。OpenSSL が知らない critical 拡張で失敗する場合は `--ignore-critical` を付けます。
- **EK 証明書は ECC P-256 の低位範囲(`0x01C0000A`、L-2 テンプレート)だけを見ます。** 高位範囲(H テンプレート)の証明書しか無い TPM では、E2 で公開鍵が一致しません。
- `/dev/tpmrm0` を使うには、通常 root 権限か tss グループへの所属が必要です。

## 実機テストの記録

実機での結果は `reports/` に残しています。各ディレクトリには、`REPORT.md`(結果と考察)と、ログ・受け渡しファイル一式が入っています。

| 日時 | 結果 | 記録 |
|---|---|---|
| 2026-11-13 11:28 | PASS 19 / FAIL 1(L2)/ SKIP 0 | `reports/p550-20261113-112800/` |

## 動作確認

swtpm 0.7.3 で次のことを確認しました(2026-11-13)。
- **`make run`**:EK 証明書とイベントログが無いので E・L 群は SKIP、ほかは全項目 PASS。
- **テスト用の CA で署名した EK 証明書を NV に書いた swtpm**
  - E1〜E3 が PASS になった。別の CA を指定すると、E3 が FAIL になった。
  - `--persist` の後に、既存の鍵(`--ak-handle 0x81000100`)を使って全項目 PASS になった。
- **テスト用のイベントログ**
  - ログと同じ値で PCR0〜7 を extend した場合、L1・L2 が PASS になった。
  - StartupLocality だけを変えたログでは、L2 が PCR0 の不一致で FAIL になった。

実機(P550)ではまだ確認していません。
