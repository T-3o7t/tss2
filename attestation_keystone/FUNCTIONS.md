# attestation_keystone の関数の説明

`attestation_keystone/` にある自作の関数を、ファイルごとに説明する。
`third_party/keystone-crypto/`(Keystone SDK からコピーした Ed25519/SHA3 の実装)は最後に一言だけ触れる。

## 全体の流れ

```
[Attester: QEMUゲスト]            [Verifier: WSL]
attester keys OUT         ──▶  verifier challenge KEYS OUT --state ST
attester respond CHAL OUT ◀──  (credential・nonce を渡す)
                          ──▶  verifier verify RESP --state ST
```

Attester は TPM(ESAPI)と Keystone の enclave を使う。Verifier は TPM を使わず、OpenSSL・tss2-mu・keystone-crypto だけで検証する。

---

## コンテキスト(状態を持つ構造体)

関数の多くは、最初の引数でコンテキスト(処理の途中の状態をまとめた構造体)を受け取る。ここでは、何を持っているか、どこで作ってどこで破棄するかを説明する。

### Attester 側

#### `attester`(attester/attester.h)

TPM とのやり取りに必要なものをまとめた、Attester の中心になるコンテキスト。`att_*` の関数はすべてこれを最初の引数に取る。

| メンバ | 内容 |
|---|---|
| `tcti` | `TSS2_TCTI_CONTEXT *`。TPM までの通り道(`device:/dev/tpmrm0`、swtpm など)。`Tss2_TctiLdr_Initialize` で作る |
| `ectx` | `ESYS_CONTEXT *`。ESAPI のコンテキスト。`tcti` の上に作り、TPM のオブジェクトを `ESYS_TR` で扱うための対応表やセッションを持つ |
| `ek` / `ak` | 使用中の EK と AK の `ESYS_TR`。使っていないときは `ESYS_TR_NONE` |
| `ek_persistent` / `ak_persistent` | その鍵が永続鍵(既存のハンドルを使った)なら 1 |

- **作る**:`att_init`。`main` で 1 回だけ呼ぶ。
- **鍵を入れる**:`att_create_ek` / `att_create_ak`(primary key として新しく作る)か、`att_use_ek` / `att_use_ak`(永続鍵を使う)。どちらを使うかは `prepare_keys` が選ぶ。
- **破棄する**:`att_fini`。`*_persistent` が 0 の鍵(作った一時鍵)は `Esys_FlushContext` で TPM から消し、1 の鍵(永続鍵)は `Esys_TR_Close` で手元の対応だけ消す。永続鍵を Flush すると TPM から消えてしまうので、このフラグで分けている。リソースマネージャのない TPM では、Flush しないとプロセスが終わったあとも transient の枠に残る。

#### ESAPI のセッション(`att_activate` の中の `session`)

`ActivateCredential` で EK を認可するためのポリシーセッション。`Esys_StartAuthSession` で開き、`PolicySecret(TPM_RH_ENDORSEMENT)` を通してから使う。ESYS のセッションは既定で continueSession が立っていて、コマンドが終わっても残るので、成否に関係なく毎回 `Esys_FlushContext` で閉じる。このコンテキストは `att_activate` の外には出ない。

#### `tee_ctx`(attester/tee_backend.h、実装は tee_keystone.cpp)

TEE を使うためのコンテキスト。`tee_backend.h` では中身を見せない型(不透明型)として宣言してあり、TEE ごとの実装が中身を決める。Keystone 版の中身は enclave を起動するのに使う 3 つのファイルのパスだけ。

| メンバ | 内容 |
|---|---|
| `eapp` | `tee-attest-eapp`(enclave のプログラム) |
| `runtime` | `eyrie-rt`(enclave のランタイム) |
| `loader` | `loader.bin` |

- **作る**:`tee_open`。`--tee DIR` の下にこの 3 つのファイルがあるかを確かめてから作る。
- **破棄する**:`tee_close`(`delete` するだけ)。
- enclave そのもの(`Keystone::Enclave`)は `tee_ctx` に入れていない。`tee_respond` を呼ぶたびにローカル変数として作って `run()` し、関数を抜けると破棄される。

#### ocall の受け渡し用の静的変数(tee_keystone.cpp)

ocall のハンドラ(`*_wrapper`)は `void *buffer` しか受け取らない関数ポインタとして登録されるので、引数でコンテキストを渡せない。そこで次の静的変数を、`tee_respond` とハンドラの間の受け渡しに使っている。

| 変数 | 内容 |
|---|---|
| `cur_in` | enclave に渡す `tee_input`。`run()` の前にセットし、終わったら `nullptr` に戻す |
| `cur_res` | enclave から返ってきた `keystone_result`(tag と report) |
| `got_res` | `OCALL_PUT_RESULT` で正しい長さの結果を受け取れたら 1 |

静的変数なので、`tee_respond` を複数のスレッドから同時に呼ぶことはできない(このプログラムは 1 スレッドで、1 回の respond で 1 回だけ呼ぶ)。

#### edge call の共有メモリ(tee_keystone.cpp)

host と enclave の間でデータを渡すための、信頼しない共有メモリ。`edge_call_init_internals` に `enclave.getSharedBuffer()` を渡して設定する。ocall の引数と戻り値はこの領域を通る。

#### `evidence`・`pcr_values`(attester/attester.h)

- `pcr_values`:sha256 バンクの PCR0〜23 の値。`have[i]` が 1 の番号だけ `value[i]` が有効。
- `evidence`:Quote 1 回分の証拠。`nonce`・`quote`(`TPM2B_ATTEST`)・`sig`(`TPMT_SIGNATURE`)・`pcrs` を持つ。`att_collect` が埋め、`respond_quote` がファイルに書き出す。

#### `options`(attester/att_main.c)

コマンドラインの指定(`--tcti`・`--ek-handle`・`--ak-handle`・`--persist`・`--eventlog`・`--tee`)。`main` で既定値を入れて解釈し、`cmd_*` に渡す。

### enclave 側(eapp/tee_attest.c)

| 変数 | 内容 |
|---|---|
| `in`(static `tee_input`) | host から受け取った入力。共有メモリから `copy_from_shared` で enclave の中にコピーしてから使う(host が途中で書き換えても影響を受けないため)。使い終わったら S を残さないように 0 で消す |
| `res`(static `keystone_result`) | host に返す tag と report |
| `h`(`hmac_sha256_ctx`)・`c`(`sha256_ctx`) | tag と rd の計算に使う。HMAC の鍵(S)が残らないように `h` も 0 で消す |

`in` と `res` は static にしてある。ソースに理由は書かれていないが、`res` は 2KB を超えるので、enclave のスタックに置かないためと考えられる。

### 共通(common/)

#### `sha256_ctx`・`hmac_sha256_ctx`(common/sha256.h)

ハッシュを少しずつ計算するためのコンテキスト。

| 型 | メンバ |
|---|---|
| `sha256_ctx` | `h[8]`(途中のハッシュ値)、`len`(これまでのバイト数)、`buf[64]`(まだ処理していない端数)、`n`(`buf` にたまっているバイト数) |
| `hmac_sha256_ctx` | `inner`(内側のハッシュの `sha256_ctx`)、`okey[64]`(外側のハッシュに使う、鍵と opad の XOR) |

`*_init` で初期化し、`*_update` を何回か呼んで、`*_final` で結果を取り出す。ヒープを使わないので破棄の関数はない(秘密を含むときは呼び出し側が 0 で消す)。

#### report.c の集計(静的変数)

`n_pass`・`n_fail`・`n_skip`。`rp_check`・`rp_skip` が数を増やし、`rp_finish` が集計の表示と終了コードの決定に使う。プロセス全体で 1 つだけの状態なので、1 回の実行で 1 回だけ集計する前提。

#### 受け渡しのディレクトリ

関数の引数ではないが、Attester と Verifier の間の状態はディレクトリに置いたファイルで持つ。

| ディレクトリ | 作る側 | 中身 |
|---|---|---|
| `keys/` | `attester keys` | `ek.pub`・`ak.pub`・`ak.name`・`ek_cert.der`・`info.txt` |
| `chal/` | `verifier challenge` | `cred_*.blob/.secret`(4 種類)、`nonce1.bin`・`nonce2.bin`・`nonce_tee.bin` |
| `st/`(`--state`) | `verifier challenge` | 答え合わせ用の値。`cred.bin`・nonce・`ak.pub`・`ak.name`・`sm_pubkey.bin`・`enclave.ref`。**Attester には渡さない** |
| `resp/` | `attester respond` | `ak.name`、`act_*.rc`・`act_ok.bin`、`tee_report.bin`・`tee_tag.bin`、`quote1/2.*`・`pcrs1/2.bin`、`eventlog.bin` |

`st/` は Verifier だけが持つ状態で、`challenge` と `verify` の間でコンテキストを引き継ぐ役目をしている。

### Verifier 側

#### `options`(verifier/vf_main.c)

`--state`・`--ca`(最大 16 個)・`--ca-dir`・`--ignore-critical`。TEE 固有のオプションは `tv_parse_opt` が tv_keystone.c の静的変数に保存する。

#### tv_keystone.c の静的変数

| 変数 | 内容 |
|---|---|
| `opt_sm_pub` / `opt_ref` | `--sm-pubkey` / `--enclave-ref` で指定したファイルのパス(challenge のときだけ使う) |
| `sm_pub[32]` | SM のデバイス公開鍵(QEMU ではテスト鍵) |
| `encl_ref[64]` | enclave の測定値の Reference Value(SHA3-512) |
| `have_ref` | Reference Value があれば 1。なければ T3 を SKIP にする |

challenge では `tv_challenge` がオプションのファイルから読んで `st/` に保存し、verify では `tv_load` が `st/` から読み戻す。`tv_appraise` はこの値を使って report を検証する。

#### 検証結果の構造体

| 型 | 内容 |
|---|---|
| `quote_result`(verifier.h) | Quote の検証結果。`parsed`・`magic`・`type`・`nonce`・`selection`・`signature`・`digest`・`reference` を 1 項目ずつ 0/1 で持ち、`why` に最初の不合格の理由を入れる。`vf_verify_quote` が埋め、`flow_report_quote` が Q2〜Q8 として表示する |
| `tv_result`(tee_verify.h) | report の検証結果。`parsed`・`signature`・`measurement`(-1 は判定なし)、取り出した `rd`、`why` |
| `el_result`(eventlog.h) | イベントログのリプレイ結果。イベント数、PCR ごとの extend の回数、StartupLocality、リプレイした PCR の値 |

#### OpenSSL のコンテキスト

どれも関数の中で作って、同じ関数の中で解放する。関数の外には出さない。

| 型 | 使う場所 | 用途 |
|---|---|---|
| `EVP_PKEY` | makecred.c・verifier.c・vf_main.c | EK・AK などの公開鍵。`tpm_ecc_to_evp` で TPM の形から作る。`cmd_challenge` / `cmd_verify` の中では最後まで持ち、最後に `EVP_PKEY_free` する |
| `EVP_PKEY_CTX` | makecred.c | 鍵の生成(`tpm_ecc_to_evp`)と ECDH(`make_credential`) |
| `EVP_MD_CTX` | verifier.c・makecred.c・vf_main.c | ハッシュの計算(pcrDigest、KDFe、rd)と、ECDSA の署名の検証 |
| `EVP_CIPHER_CTX` | makecred.c | AES-128-CFB による encIdentity の暗号化 |
| `OSSL_PARAM_BLD` / `OSSL_PARAM` | makecred.c | 公開鍵の座標から `EVP_PKEY` を作るためのパラメータ |
| `X509_STORE` / `X509_STORE_CTX` | ekcert.c | 信頼する CA の集まりと、証明書チェーンの検証 1 回分の状態 |

`make_credential` では、途中で作った seed・AES の鍵・HMAC の鍵を、終わったら `OPENSSL_cleanse` で消している。

### tools/measure_keystone.c

#### `sha3_ctx_t`(third_party/keystone-crypto/common/sha3.h)

SHA3 を少しずつ計算するためのコンテキスト。`st`(Keccak の 200 バイトの状態)、`pt`(状態の中の現在位置)、`rsiz`(rate)、`mdlen`(出力の長さ)を持つ。`sha3_init(&ctx, 64)` で SHA3-512 として初期化し、サイズの並びと 3 つのファイルのページを `sha3_update` で足し込み、`sha3_final` で測定値を取り出す。

---

## common/:Attester・Verifier・enclave で共通に使うもの

### common.c

| 関数 | 説明 |
|---|---|
| `make_selection` | Quote の対象にする PCR を決める。sha256 バンクの PCR0〜7(ブート時の測定)と PCR16(TEE の report を記録する場所) |

### keycheck.c:OpenSSL を使わないので両側で使える

| 関数 | 説明 |
|---|---|
| `vf_check_ek` | EK の公開鍵が MakeCredential の前提を満たすかを調べる。条件は ECC P-256、nameAlg=SHA-256、AES-128-CFB、restricted decrypt(sign は不可) |
| `vf_check_ak` | AK が Quote に使える鍵かを調べる。条件は restricted・fixedTPM・fixedParent・sensitiveDataOrigin を持つ署名鍵で、ECDSA-SHA256 であること(decrypt は不可) |

### report.c:テスト結果の表示と集計

| 関数 | 説明 |
|---|---|
| `rp_group` | `== タイトル ==` の見出しを出す |
| `rp_check` | 条件が真なら `[PASS]`、偽なら理由付きで `[FAIL]` を出して数え、条件をそのまま返す |
| `rp_skip` | `[SKIP]` を出して数える |
| `rp_info` / `rp_info_hex` | 字下げした補足や 16 進のダンプを出す |
| `rp_rc_str` | `TSS2_RC` を文字列にする。成功なら「成功」、それ以外は `Tss2_RC_Decode` の結果 |
| `rp_finish` | 集計を出し、終了コードを返す(0=全部合格、1=不合格あり、2=判定が 1 件もない) |

### sha256.c:依存のない SHA-256 と HMAC

libc のない enclave と、OpenSSL を使わない Attester のための実装。

| 関数 | 説明 |
|---|---|
| `block`(static) | 64 バイトのブロック 1 つ分の圧縮関数 |
| `sha256_init` / `_update` / `_final` | 少しずつデータを渡して SHA-256 を計算する |
| `sha256` | 1 回の呼び出しで SHA-256 を計算する |
| `hmac_sha256_init` / `_update` / `_final` | HMAC-SHA256 を計算する。鍵は 64 バイト以下 |

### xfer.c:受け渡しファイルの読み書き

ファイルはディレクトリにまとめて置き、TPM の構造体は 1 つずつ別のファイルにする。

| 関数 | 説明 |
|---|---|
| `join`(static) | `dir/name` のパスを作る |
| `xf_mkdir` / `xf_exists` | ディレクトリを作る(既にあっても成功)/ファイルがあるかを調べる |
| `xf_write` | バイト列をファイルに書く |
| `xf_read_path` / `xf_read` | ファイル全体を malloc した領域に読む。sysfs のようにサイズ 0 と報告されるファイルも EOF まで読む |
| `xf_read_exact` | ちょうど n バイトのファイルを読む(nonce など) |
| `xf_write_rc` / `xf_read_rc` | `TSS2_RC` を `0x%08x` のテキストで書く/読む |
| `xf_write_pcrs` / `xf_read_pcrs` | `pcr_values`(`have[24]` と `value[24][32]`)をそのまま書く/読む |
| `xf_write_<T>` / `xf_read_<T>` | マクロ `XF_DEFINE` で作る。`TPM2B_PUBLIC`・`TPM2B_NAME`・`TPM2B_DIGEST`・`TPM2B_ID_OBJECT`・`TPM2B_ENCRYPTED_SECRET`・`TPM2B_ATTEST`・`TPMT_SIGNATURE` を tss2-mu でマーシャルした形で書き、読むときは全部消費できたかも調べる。アーキテクチャが違っても同じ形になる |

`tee.h` と `keystone_tee.h` には関数はない。それぞれ TEE とのデータの決まり(`tee_input`、ラベル、ファイル名)と、Keystone の report(2048B)の中の各フィールドの位置を定義している。

---

## attester/:QEMU ゲストで動く側

### attester.c:ESAPI で TPM を操作する

| 関数 | 説明 |
|---|---|
| `att_init` / `att_fini` | TCTI と ESYS を初期化する/後片付けする。作った一時鍵は Flush し、永続鍵は Close だけする(リソースマネージャがないと transient の枠に残るため) |
| `create_primary`(static) | `Esys_CreatePrimary` の薄いラッパー |
| `att_create_ek` | TCG EK Credential Profile のテンプレート L-2(ECC P-256、PolicySecret(endorsement))で EK を endorsement 階層の primary key として作る |
| `att_create_ak` | ECC P-256 / ECDSA-SHA256 の restricted 署名鍵を owner 階層の primary key として作る。seed から決まるので、同じ TPM なら毎回同じ鍵になる |
| `att_ak_name` | TPM が持っている AK の Name を得る |
| `att_activate` | ポリシーセッションを開いて PolicySecret(endorsement) を通し、`ActivateCredential`(AK と EK を使う)で credential の中の secret を取り出す。セッションは成否に関係なく Flush する |
| `att_measure` | PCR16 をリセットし、測定値を 1 回 extend する。Verifier はこの値を `SHA256(0^32‖m)` として計算し直せる |
| `att_quote` | nonce を qualifyingData にして AK で Quote する |
| `att_pcr_read` | PCR_Read が 1 回で返す数には上限があるので、返ってきた分を要求から外しながら繰り返して読む |
| `att_collect` | measure → quote → pcr_read を 1 回分まとめて行い、`evidence` に入れる |
| `open_public`(static) | 永続ハンドルから ESYS_TR を作り、`ReadPublic` で公開部分を読む |
| `att_read_public` | 永続鍵の公開部分だけを読む(使い終わったら Close する) |
| `att_use_ek` / `att_use_ak` | TPM に既にある永続鍵を EK/AK として使う |
| `persist`(static)、`att_persist_ek` / `_ak` | `EvictControl` で鍵を永続化する |
| `att_list_handles` | `GetCapability(HANDLES)` で永続ハンドルや NV インデックスを列挙する。別の種類のハンドルに入ったところで止める |
| `open_nv`(static)、`att_nv_info` | NV インデックスのサイズと属性を得る |
| `nv_chunk`(static) | `TPM2_PT_NV_BUFFER_MAX`(1 回に読める長さ)を得る |
| `att_nv_read` | NV 全体を少しずつ読む。ownerRead の属性があればそれを優先し、なければ authRead で読む(EK 証明書を読むため) |

### tee_keystone.cpp:`tee_backend.h` の Keystone 版

| 関数 | 説明 |
|---|---|
| `print_wrapper` | ocall `OCALL_PRINT`。enclave からの文字列を stderr に出す |
| `get_input_wrapper` | ocall `OCALL_GET_INPUT`。静的変数 `cur_in`(`tee_input`)を共有メモリに置いて返す |
| `put_result_wrapper` | ocall `OCALL_PUT_RESULT`。tag と report(`keystone_result`)を受け取り、`cur_res` に保存する |
| `tee_name` | `"Keystone"` を返す |
| `exists`(static) | ファイルがあるかを調べる |
| `tee_open` | `tee-attest-eapp`・`eyrie-rt`・`loader.bin` と `/dev/keystone_enclave` があるかを確かめる |
| `tee_close` | コンテキストを解放する |
| `tee_keys` | 何もしない。Verifier はテスト用の dev 鍵と、ビルド時に計算した測定値を使うため |
| `tee_respond` | enclave を初期化し、ocall を登録して `run()` する。結果として tag と 2048B の report を返す |

### att_main.c:`attester` コマンドの本体

| 関数 | 説明 |
|---|---|
| `key_type` / `attr_str` | 鍵の種類と属性を表示用の文字列にする |
| `same_ecc_key` | 2 つの ECC 公開鍵の座標が同じかを比べる |
| `usable_ak` | `vf_check_ak` に加えて userWithAuth があるか(空パスワードで使えるか)を調べる |
| `prepare_keys` | K1・K2。`--ek-handle` に使える EK があればそれを使い、なければ L-2 で作る。AK は `--ak-handle` で指定した鍵か、primary key として新しく作った鍵を使う |
| `persist_keys` | `--persist` のとき、作った鍵を空いている永続ハンドルに置く。別の鍵が既にあるハンドルには置かない |
| `probe_persistent` / `probe_nv` | 永続ハンドルと NV インデックスを一覧にし、EK/AK に使えるか、EK 証明書かを注記する |
| `cmd_probe` | `probe` サブコマンド。上の 2 つに加え、このプログラムが使うことになる EK/AK、EK 証明書があるか、TEE を使えるかを表示する |
| `cmd_keys` | `keys OUT`。`ek.pub`・`ak.pub`・`ak.name`・`ek_cert.der`・`info.txt` を書き、TEE を使えるか(T0)を調べる |
| `respond_quote` | `nonceN.bin` を読み、`att_collect` で `quoteN.attest/.sig` と `pcrsN.bin` を書く(Q1・Q1b) |
| `cmd_respond` | `respond CHAL OUT`。①credential 4 種類を ActivateCredential にかける(C1)。②ok の secret・nonce_T・AK の Name を enclave に渡し、report と tag を受け取る(T1)。③SHA256(report) で Quote し、1bit 変えた report のハッシュでもう 1 回 Quote する(N4 用)。④イベントログをコピーする |
| `usage` / `parse_handle` / `main` | 引数を解釈する(ハンドルは `0x81xxxxxx` に限る)。TPM に接続し、サブコマンドに振り分ける |

---

## eapp/tee_attest.c:enclave の中

| 関数 | 説明 |
|---|---|
| `print` | `OCALL_PRINT` で host に文字列を送る |
| `main` | `OCALL_GET_INPUT` で入力を受け取り、enclave の中にコピーしてから長さを検査する。次に `tag = HMAC(S, ラベル‖nonce_T‖Name)` と `rd = SHA256(ラベル‖nonce_T‖Name‖tag)` を計算し、S を消す。`attest_enclave(rd)` で SM の署名が付いた report を作り、`OCALL_PUT_RESULT` で返す |

---

## verifier/:WSL で動く側

### verifier.c

| 関数 | 説明 |
|---|---|
| `vf_make_credential` | `make_credential` の結果をアンマーシャルし、ESAPI の構造体として返す |
| `ecdsa_verify`(static) | `TPMT_SIGNATURE` の (r, s) を DER にし、OpenSSL で ECDSA-SHA256 の署名を検証する |
| `same_selection`(static) | 2 つの PCR 選択が等しいかを比べる(sizeofSelect の違いは 0 として扱う) |
| `recompute_digest`(static) | 選択した順に PCR 値を連結して SHA-256 をとり、pcrDigest を計算し直す |
| `vf_pcr16_expected` | `SHA256(0^32 ‖ m)`、つまり PCR16 の期待値を計算する |
| `vf_verify_quote` | `TPMS_ATTEST` を解析し、magic・type・nonce・PCR 選択・署名・pcrDigest・PCR16 の期待値を 1 項目ずつ判定して `quote_result` に入れる |
| `vf_quote_ok` | 全項目が合格かを返す(PCR16 の照合を含めるかは引数で選ぶ) |

### makecred.c:TPM2_MakeCredential をソフトウェアで行う

| 関数 | 説明 |
|---|---|
| `tpm_ecc_to_evp` | ECC P-256 の `TPM2B_PUBLIC` を OpenSSL の `EVP_PKEY` にする |
| `tpm_name_of` | オブジェクトの Name(`nameAlg ‖ SHA256(TPMT_PUBLIC)`)を計算する |
| `put_u32`(static) | ビッグエンディアンで 32bit を書く |
| `kdfa`(static) | TPM の KDFa(HMAC-SHA256 のカウンタモード) |
| `kdfe`(static) | TPM の KDFe(ECC の secret sharing で使う) |
| `ec_point_xy`(static) | EC 公開鍵から (x, y) を取り出す |
| `make_credential` | 一時鍵と EK で ECDH を行い、KDFe で seed を作る。seed から KDFa で AES の鍵と HMAC の鍵を作り、`encIdentity` と `outerHMAC` を計算して、blob と secret をマーシャルした形で返す |

### ekcert.c:EK 証明書

| 関数 | 説明 |
|---|---|
| `ek_cert_parse` | DER を X509 として解析する(後ろの詰め物は無視する) |
| `ek_cert_matches` | 証明書の公開鍵と EK が同じかを比べる(E2) |
| `ek_cert_verify` | `--ca` と `--ca-dir` を信頼点にして証明書チェーンを検証する(E3)。未知の critical 拡張を無視するオプションもある |
| `ek_cert_print` | 発行者と有効期限を表示する |

### eventlog.c:TCG2 イベントログ

| 関数 | 説明 |
|---|---|
| `le32` / `le16`(static) | リトルエンディアンの整数を読む |
| `extend`(static) | PCR を 1 回 extend する(SHA-256) |
| `el_replay_sha256` | 先頭の SpecID イベントでアルゴリズムの一覧を読み、以降のイベントの sha256 ダイジェストで PCR をリプレイする。StartupLocality と、PCR17〜22 の初期値(全 0xFF)も反映する |

### flow.c:Quote の判定の表示と攻撃の検知

| 関数 | 説明 |
|---|---|
| `flow_report_quote` | `quote_result` を Q2〜Q8 として表示する |
| `flow_negative_offline` | 正しい Quote を、新しい nonce(N1)、1bit 改ざんした Quote(N2)、別の鍵(N3)で検証し直し、どれも不合格になることを確かめる |
| `flow_report_n4` | 測定値を変えた Quote が、署名と pcrDigest は合格し、PCR16 の照合だけ不合格になることを確かめる(N4) |

### tv_keystone.c:`tee_verify.h` の Keystone 版

| 関数 | 説明 |
|---|---|
| `tv_parse_opt` / `tv_usage` | `--sm-pubkey` と `--enclave-ref` を解釈する/usage に足す行を返す |
| `hexval` / `read_hex`(static) | 16 進のファイルを、ちょうど n バイトとして読む |
| `tv_challenge` | SM のデバイス公開鍵と enclave の Reference Value を読み、state に保存する(T0) |
| `tv_load` | verify のとき、state から公開鍵と Reference Value を読み戻す |
| `tv_rd_offset` | report の中の rd の位置を返す(N5 で改ざんする場所) |
| `data_len_of`(static) | report の `data_len` を読む(リトルエンディアン 8B) |
| `tv_appraise` | 長さと data_len を確かめて rd を取り出す。次に、dev 公開鍵が指定と一致するか、dev 鍵で SM の署名、SM 鍵で enclave の署名を検証する(Ed25519 の SHA3-512 版)。最後に enclave の測定値を Reference Value と比べる |
| `tv_print` | enclave と SM の測定値の先頭 32B を表示する |

### vf_main.c:`verifier` コマンドの本体

| 関数 | 説明 |
|---|---|
| `same_name` | 2 つの `TPM2B_NAME` が等しいかを比べる |
| `tee_tag` / `tee_rd` | enclave と同じ tag と rd を、OpenSSL で独立に計算する |
| `ref16_of` | report から PCR16 の期待値(`SHA256(report)` を extend した値)を計算する |
| `check_ek_cert` | E1〜E3(解析、EK と一致するか、CA で検証できるか) |
| `write_cred` | `cred_<kind>.blob/.secret` を書く |
| `make_challenge` | 4 種類の credential を作る。ok(正しい)、badname(Name を変える)、badhmac(HMAC を 1bit 変える)、badek(別の EK 宛て)。答えは ok の分だけ覚えておく |
| `cmd_challenge` | K3〜K5 で鍵を検査し、E 群、T0 を行う。そのあと credential と nonce1・nonce2・nonce_T を OUT に書き、答え合わせ用の値を state に書く |
| `check_reject` | C3〜C5。不正な credential を TPM が拒否したかを `act_*.rc` で確かめる |
| `read_quote` | `quoteN.attest/.sig` と `pcrsN.bin` を読む |
| `check_eventlog` | L1〜L2。ログをリプレイした PCR0〜7 が Quote の値と一致するかを調べ、一致しなければ違う PCR の値を表示する |
| `cmd_verify` | K6(AK が同じか)→ C1〜C5 → T1〜T5(report の署名・測定値・rd・tag)→ Q1〜Q8 → T6(PCR16 が report に束縛されているか)→ N1〜N4 → N5〜N8(report の改ざん、別の secret、report の差し替え、古い report の再送)→ L1〜L2 の順に検証する |
| `usage` / `main` | 引数を解釈する。TEE 固有のオプションは `tv_parse_opt` に任せる |

---

## tools/measure_keystone.c:riv からのコピー

| 関数 | 説明 |
|---|---|
| `read_file` | ファイル全体を読む |
| `page_up` | 4KiB 単位に切り上げる |
| `extend_pages` | ファイルを 4KiB ページで SHA3 に足し込む。最後のページはゼロで埋める |
| `hexval` / `load_refv` | hex128 の Reference Value を読む |
| `usage` / `main` | `SHA3-512(sizes ‖ pages(loader) ‖ pages(runtime) ‖ pages(eapp))` を計算し、SM と同じ enclave の測定値をビルド成果物から再現する。`--check` を付けると比較もする |

`third_party/keystone-crypto/` は Keystone SDK の Ed25519(SHA3-512 版)と SHA3 の実装。このプログラムから使っているのは `ed25519_verify` と `sha3_*` だけ。
