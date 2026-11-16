# attestation/ テストプログラム解説

`attest_flow` は、TPM を使ったリモートアテステーションの手順(鍵の準備 → credential activation → Quote → 攻撃の検知)を、1本のプログラムで順番に試すテストです。
項目ごとに `[PASS]` / `[FAIL]` / `[SKIP]` を出力します。

## 1. 全体の構成

1つのプロセスの中で、2つの役割を交互に呼び出します。

| 役割 | ファイル | 使うもの | やること |
|---|---|---|---|
| Attester(検証される側) | `attester/attester.c` / `attester.h` | ESAPI(tss2-esys)で TPM を直接操作 | EK・AK の生成、ActivateCredential、PCR16 への測定値の記録、Quote、PCR_Read |
| Verifier(検証する側) | `verifier/verifier.c` / `verifier.h`、`verifier/makecred.c` / `makecred.h` | OpenSSL と tss2-mu だけ(TPM は使わない) | 公開鍵の属性検査、Name の計算、MakeCredential、Quote の検証 |
| テストの進行と表示 | `attest_flow.c` | — | 上の2つを呼び、`check()` / `skip()` で結果を表示・集計する |
| ビルド・実行 | `Makefile`、`run-swtpm.sh` | gcc、swtpm | `make` でビルド、`make run` で使い捨ての swtpm 上で実行 |

**Verifier が TPM を使わない理由**:Verifier まで TPM(あるいは同じ ESAPI の実装)で計算すると、両者に共通する解釈の誤りがあっても結果が一致してしまい、誤りに気づけません。そこで MakeCredential も Quote の検証も、仕様に従って OpenSSL で独立に計算しています(`verifier.h` 冒頭のコメント)。

## 2. main の処理の順序(`attest_flow.c`)

1. 引数を解析します。指定できるのは `--tcti STR` だけで、それ以外の引数を渡すと終了コード 2 で終わります。
2. 環境変数 `TSS2_LOG` を `esys+none` にします(すでに指定されていれば上書きしません)。C3〜C5 で TPM がわざとエラーを返すため、そのログを抑えるためです。
3. `att_init()` で TCTI と ESYS を初期化します。TPM に接続できなければ終了コード 2 で終わります。
4. 準備として次の3つを用意します。
   - `make_selection()`:Quote と PCR_Read の対象。sha256 バンクの PCR0〜7 と PCR16(`pcrSelect = {0xFF, 0x00, 0x01}`)です。
   - `measurement_of()`:測定値の代わりに使う値です。ラベル文字列の SHA-256 で、正しい値 `m_good` と改ざんを想定した値 `m_bad` の2つを作ります。
   - `vf_pcr16_expected(m_good)`:PCR16 の期待値(Reference Value)`ref16` を計算します。
5. K → C → Q → N の順にテストを実行し、最後に `結果: PASS x / FAIL y / SKIP z` を表示します。

1回分の証拠(evidence)の収集は `collect()` にまとめてあります。
nonce を `RAND_bytes` で作り、`att_measure`(PCR16 のリセットと extend)、`att_quote`、`att_pcr_read` の順に呼びます。

## 3. 各テスト項目

### K群 鍵の準備

| ID | 内容 | 実装 |
|---|---|---|
| K1 | EK を作れる | `att_create_ek`:endorsement 階層に CreatePrimary で作る。テンプレートは TCG EK Credential Profile の L-2(ECC P-256、restricted decrypt、AES-128-CFB、authPolicy = PolicySecret(TPM_RH_ENDORSEMENT) のダイジェスト `ek_policy`) |
| K2 | AK を作れる | `att_create_ak`:owner 階層に、ECC P-256 / ECDSA-SHA256 の restricted 署名鍵として作る(userWithAuth、パスワードは空) |
| K3 | EK 公開鍵が MakeCredential の前提を満たす | `vf_check_ek`:ECC P-256、nameAlg が SHA-256、AES-128-CFB、restricted かつ decrypt で sign ではない。`makecred.c` が KDF のハッシュと暗号を決め打ちしているので、その前提を確かめる |
| K4 | AK 公開鍵が Quote 用の鍵の属性を持つ | `vf_check_ak`:restricted、sign、fixedTPM、fixedParent、sensitiveDataOrigin を持ち、decrypt を持たない。署名方式が ECDSA-SHA256 |
| K5 | Verifier が計算した AK の Name が TPM の Name と一致する | `tpm_name_of`(Name = `0x000B` ∥ SHA-256(マーシャルした TPMT_PUBLIC))と、`att_ak_name`(`Esys_TR_GetName`)を比べる |

- K1 か K2 が失敗すると、その時点で終了します(`goto done`)。
- K3〜K5 のどれかが不合格の場合や、公開鍵を EVP_PKEY に変換できない場合も、以降は実行しません。

**K4 で restricted を要求する理由**:restricted でない署名鍵は、TPM の外で作ったデータ(偽の TPMS_ATTEST)にも署名できます。そのような鍵の署名は、Quote の根拠になりません。

### C群 credential activation(AK が EK と同じ TPM にあるか)

Verifier は、32バイトの乱数 `cred` を「EK 宛てに暗号化し、AK の Name に束縛した」credential にして渡します。
TPM がこれを復元できれば、その TPM は EK の秘密鍵を持ち、Name が一致する AK を同じ TPM に読み込んでいることになります。

MakeCredential の計算(`makecred.c`、TPM 2.0 Part 1 の24章と附属書C):

```
Z           = ECDH(一時鍵, EK) の x 座標
seed        = KDFe(SHA-256, Z, "IDENTITY", 一時鍵.x, EK.x, 256)
symKey      = KDFa(SHA-256, seed, "STORAGE", name, -, 128)
encIdentity = AES-128-CFB(symKey, IV=0, TPM2B_DIGEST(credential))
hmacKey     = KDFa(SHA-256, seed, "INTEGRITY", -, -, 256)
outerHMAC   = HMAC-SHA256(hmacKey, encIdentity ∥ name)
blob        = TPM2B_ID_OBJECT(TPM2B_DIGEST(outerHMAC) ∥ encIdentity)
secret      = TPM2B_ENCRYPTED_SECRET(TPMS_ECC_POINT(一時鍵の公開点))
```

`vf_make_credential` は、`make_credential` の出力(マーシャル形式)を tss2-mu でアンマーシャルし、ESAPI に渡せる構造体にします。

`att_activate` は次の順に処理します。
1. ポリシーセッションを開始する。
2. `Esys_PolicySecret(TPM_RH_ENDORSEMENT)` で、EK の authPolicy を満たす。
3. `Esys_ActivateCredential(AK, EK)` を呼ぶ。AK はパスワード、EK はポリシーセッションで認可する。
4. セッションを Flush する。ESYS のセッションは continueSession が立っているので、成否にかかわらず残るためです。

| ID | 内容 | 試し方 |
|---|---|---|
| C1 | ActivateCredential が成功する | 正しい credential を渡す |
| C2 | 復元された値が Verifier の乱数と一致する | `got` と `cred` を `memcmp` で比べる。合格すると `activated = 1` |
| C3 | 違う Name に束縛した credential を拒否する | AK の Name の最後のバイトを1bit反転し(`bad_name`)、その Name で credential を作る |
| C4 | HMAC を改ざんした credential を拒否する | `blob.credential[2]` を1bit反転する。先頭2バイトは TPM2B_DIGEST の size なので、ここは outerHMAC の先頭バイト |
| C5 | 別の EK 宛ての credential を拒否する | OpenSSL で新しく作った P-256 鍵を EK の代わりにして credential を作る |

実行すると、C3〜C5 はどれも TPM が `integrity check failed` で拒否します。理由はそれぞれ次のとおりです。
- C3:outerHMAC の計算に、TPM が持っている AK の Name が入るため、HMAC が合いません。
- C4:HMAC そのものを壊しているため、HMAC が合いません。
- C5:ECDH の結果が変わり、seed と hmacKey が変わるため、HMAC が合いません。

### Q群 Quote

C2 が合格した場合(activation 済みの AK がある場合)だけ実行します。

`collect(m_good)` の中で、次の3つを順に行います。
1. `att_measure`:`Esys_PCR_Reset(PCR16)` で PCR16 を全ゼロに戻し、`Esys_PCR_Extend` で `m_good` を1回 extend する。
2. `att_quote`:nonce を qualifyingData(extraData)に入れ、PCR0〜7・16 を AK で Quote する。署名方式は NULL(AK の既定の ECDSA-SHA256)。
3. `att_pcr_read`:PCR_Read は1回で返す数に上限があるので、返ってきた分を要求から外しながら繰り返して全部読む。

続いて `vf_verify_quote` で検証します。

| ID | 確かめること | 実装の要点 |
|---|---|---|
| Q1 | PCR16 に測定値を記録して Quote できる | `collect` が成功する。失敗するとそこで終了 |
| Q2 | magic = `TPM_GENERATED_VALUE` | まず `Tss2_MU_TPMS_ATTEST_Unmarshal` で解析できること(余りのバイトが無いことも含む)を確かめる。magic は TPM 自身が作ったデータであることを示す |
| Q3 | type = `TPM_ST_ATTEST_QUOTE` | — |
| Q4 | extraData = 送った nonce | 鮮度の確認(再送されたものでないこと) |
| Q5 | Quote 内の PCR 選択が要求どおり | `same_selection` で比べる。sizeofSelect が違っても、足りない分を0とみなして比べる |
| Q6 | 署名を AK の公開鍵で検証できる | `ecdsa_verify`:TPMT_SIGNATURE の r, s を DER 形式の ECDSA_SIG にし、`EVP_DigestVerify`(SHA-256)で attestationData 全体を検証する |
| Q7 | PCR_Read の値から再計算した pcrDigest が一致する | `recompute_digest`:選択した順(PCR 番号の昇順)に PCR 値を連結し、その SHA-256 を Quote 内の pcrDigest と比べる |
| Q8 | PCR16 が期待値と一致する | `ref16 = SHA-256(0^32 ∥ m_good)`(PCR extend の定義そのもの)と PCR16 を比べる。Q7 が合格していることも条件 |

**Q7 と Q8 を分けている理由**
- Q7 で確かめているのは、「PCR_Read で受け取った値が、署名された Quote の中身と一致する」ことです。
- Q8 で確かめているのは、「その値が期待どおり(正しい状態)である」ことです。
- PCR0〜7 は期待値を持っていないので、Q7 の整合確認だけを行い、Q8 の照合はしません。

### N群 攻撃・誤りの検知

正しい Quote が Q2〜Q8 のすべてに合格した場合(`vf_quote_ok(&qr, 1)`)だけ実行します。

| ID | 攻撃・誤り | 期待する結果 |
|---|---|---|
| N1 | 再送攻撃:古い Quote を、新しく作った nonce で検証する | `nonce` が不合格になり、全体も不合格になる |
| N2 | 改ざん:attestationData の最後のバイト(pcrDigest の末尾)を1bit反転する | `signature` が不合格になる |
| N3 | 鍵のすり替え:activation していない新しい P-256 鍵で署名を検証する | `signature` が不合格になる |
| N4 | 測定値の変化:`m_bad` で `collect` をやり直し、`ref16`(`m_good` から計算した期待値)で検証する | `signature` と `digest` は合格し、`reference` だけが不合格になる |

N4 は、「TPM は正直に報告している(署名も pcrDigest も正しい)が、測定された中身が期待と違う」状況を再現しています。この違いを見つけられるのは Reference Value との照合だけである、ということを確かめるテストです。

## 4. SKIP と早期終了の条件

| 条件 | 扱い | 理由 |
|---|---|---|
| K1・K2 の失敗、または K3〜K5 の不合格 | 以降は実行しない | 鍵が無い、または鍵を信用できない |
| C2 の不合格 | C3〜C5 を SKIP | 正しい credential が通らないと、拒否の理由が Name・HMAC・EK のどれの違いによるものか区別できない |
| activation が不合格 | Q群を SKIP(N群も SKIP) | TPM にあると確かめていない AK の Quote は、信用する根拠が無い |
| 正しい Quote が不合格 | N群を SKIP | 正しいものが通らない状態で「偽物が落ちた」と言っても意味が無い |
| Q1 の失敗 | 終了 | Quote を取れない |

終了コード:
- 0:全項目合格
- 1:不合格が1つ以上ある
- 2:引数の誤り、TPM に接続できない、または PASS も FAIL も0件

## 5. ビルドと実行

```sh
sudo apt-get install -y libtss2-dev libssl-dev swtpm
make
make run                                   # run-swtpm.sh:一時ディレクトリで swtpm を起動(既定のポートは 2321、制御用は 2322)
bin/attest_flow --tcti device:/dev/tpmrm0    # 実 TPM(sudo か tss グループが必要)
TSS2_LOG=esys+warning bin/attest_flow ...    # ESYS のエラーログを見たいとき
```

`run-swtpm.sh` は `not-need-init,startup-clear` を指定して swtpm を起動し、終了時に trap で swtpm を止めて一時ディレクトリを消します。
`SWTPM_PORT` でポートを変えられます。

## 6. 実行結果(swtpm、2026-10-23)

```
== K 鍵の準備(Attester が作り、Verifier が公開鍵を検査する) ==
[PASS] K1  EK を作れる(endorsement 階層、L-2 テンプレート)
[PASS] K2  AK を作れる(owner 階層、ECC P-256 の restricted 署名鍵)
[PASS] K3  EK 公開鍵が MakeCredential の前提を満たす
[PASS] K4  AK 公開鍵が Quote 用の鍵の属性を持つ
[PASS] K5  Verifier が計算した AK の Name が TPM の Name と一致
       AK の Name: 000bb1c2adfe5a1c51f54bf20b902a57d2c0804eb80b5d2be7c4d00266227086a067

== C credential activation(AK が EK と同じ TPM にあるか) ==
[PASS] C1  ActivateCredential が成功する
[PASS] C2  復元された値が Verifier の乱数と一致する
[PASS] C3  AK と違う Name に束縛した credential を TPM が拒否する
       TPM の応答: tpm:parameter(1):integrity check failed
[PASS] C4  HMAC を1bit変えた credential を TPM が拒否する
       TPM の応答: tpm:parameter(1):integrity check failed
[PASS] C5  別の EK 宛てに作った credential を TPM が拒否する
       TPM の応答: tpm:parameter(1):integrity check failed

== Q Quote(nonce と PCR0〜7・16 を AK で署名させて検証する) ==
[PASS] Q1 〜 Q8
       PCR16: 0e7a6956143420eaae81f4de26b910288fd02c4badf2446b1bcfa622ab447aad

== N 攻撃・誤りの検知(Verifier が見破れるか) ==
[PASS] N1 〜 N4

結果: PASS 22 / FAIL 0 / SKIP 0
```

(Q群と N群の各行は省略しています。)

## 7. 注意点と、このテストが保証しないこと

- **PCR16 をリセットします。** 実 TPM で動かすと、ほかのツールが PCR16 に記録していた値は消えます。
- **PCR0〜7 は期待値と照合しません。** Quote と pcrDigest の整合だけを確かめます。
- **EK 証明書を検証していません。** そのため、「本物の TPM である」ことまでは確かめていません。
- **Attester と Verifier が同じプロセスにあります。** 公開鍵や credential の受け渡しは、信頼できる経路を前提にしています。
- EK と AK は primary key なので、同じ TPM では毎回同じ鍵になります。終了時に `att_fini` で Flush するので、TPM の transient 枠には何も残りません。

このテストで確かめているのは、TPM と ESAPI を使った手順と、Verifier の検証ロジックが正しく動くことです。
