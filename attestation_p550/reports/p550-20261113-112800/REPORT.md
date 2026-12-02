# P550 実機テスト記録 — 2026-11-13 11:28

`run-p550.sh` を使い、WSL(Verifier)から P550(Attester)を操作して、一連のテストを初めて実行した記録です。

**結果: PASS 19 / FAIL 1 / SKIP 0**。不合格は L2(イベントログと PCR0〜7 の照合)だけでした。

## 環境

| 項目 | 内容 |
|---|---|
| Attester | P550(riscv64)、`/dev/tpmrm0`(tss グループ)、TCTI `device:/dev/tpmrm0` |
| TPM | Infineon SLM 9670(EK 証明書の SAN: 製造元 `id:49465800`、ファームウェア `0D0B`) |
| ファームウェア | U-Boot 2024.01(Feb 10 2025)、EFI TCG2 で measured boot を行う |
| Verifier | WSL(x86_64) |
| プログラム | `attestation_p550`(コミット a53cf83)+ `run-p550.sh` |
| オプション | `ATTESTER_ARGS`・`VERIFIER_ARGS` の指定なし(CA の指定なし) |

## TPM の状態(`attester probe`)

- **永続ハンドル**:なし。EK と AK は、どちらも primary key として作った(`keys/info.txt`)。
- **NV**:
  - `0x01C00002`:RSA 2048 EK 証明書(1422 バイト)
  - `0x01C0000A`:ECC P-256 EK 証明書(803 バイト)
- **ECC EK 証明書**:
  - 発行者は `Infineon OPTIGA(TM) TPM 2.0 ECC CA 041`、有効期限は 9999-12-31。
  - 公開鍵は、L-2 テンプレートで作った EK と一致した。
  - AIA に記載された中間 CA の取得先:`http://pki.infineon.com/OptigaEccMfrCA041/OptigaEccMfrCA041.crt`
- **AK の Name**:`000b414955c255c0dfec84d149536af3608588d798143c6e58422b5afcb2c855d23e`

## 結果

| 群 | 結果 | 内容 |
|---|---|---|
| K1〜K6 | 全合格 | `keys` と `respond` で同じ AK になった |
| E1・E2 | 合格 | EK 証明書を解析でき、公開鍵が EK と一致した |
| E3 | SKIP | CA を指定していない |
| C1〜C5 | 全合格 | 偽の credential 3種類は、TPM がすべて `integrity check failed` で拒否した |
| Q1〜Q8 | 全合格 | PCR16 は `0e7a6956…`(期待値どおり) |
| N1〜N4 | 全合格 | 再送・改ざん・別の鍵・測定値の変化を、すべて検知した |
| L1 | 合格 | イベントログ 3466 バイト、25件、StartupLocality 0 |
| **L2** | **不合格** | PCR0〜7 のすべてで、ログのリプレイ値と Quote の値が違う |

## L2 不合格の調査

### イベントログの中身(sha256 バンク)

| PCR | イベント |
|---|---|
| 0 | `EV_S_CRTM_VERSION`("U-Boot 2024.01 …")、セパレータ |
| 1 | SMBIOS テーブル(0x8000000b)、セパレータ |
| 2・3・6 | セパレータのみ |
| 4 | `EFI_BOOT_SERVICES_APP` ×2、`EFI_ACTION`("Calling EFI Application from Boot Option")、セパレータ |
| 5 | GPT、セパレータ、`EFI_ACTION`("Exit Boot Services …")×2 |
| 7 | Secure Boot の変数(SecureBoot・PK・KEK・db・dbx・DeployedMode・AuditMode)、セパレータ |

上の表のほかに、PCR9 にも2件ある(LoadOptions と initrd)。

### 分かったこと

- **このプログラムのリプレイ計算の誤りではない可能性が高い。**
  - Q8 が合格しているので、PCR の extend の計算は TPM の計算と一致している。
  - 各イベントの sha256 ダイジェストは、イベントの中身と整合していた。ただし、EFI アプリなど、中身でなくイメージのハッシュを記録するイベントは除く。
- **PCR2・3・6 の値**
  - ログではセパレータ(`00000000`)が1回 extend されているだけなので、正しい値は `3d458cfe…` になるはず。
  - TPM の値は3つとも同じ `c913c326f14a2df8327f3057e647e7dcc57ceaa5fb6761fafdc9dcc73f70d639` だった。
- **試して、どれも一致しなかった仮説**
  - セパレータを複数回 extend した(20万回まで)
  - SHA1 のダイジェストを 0 で埋めて、またはそのまま extend した
  - セパレータの値が `FFFFFFFF` か `01000000` だった
  - PCR の初期値が locality 1〜4 か、全 `FF` だった
  - SHA-384 のダイジェストを切り詰めて extend した
  - SHA-256 を2回かけたダイジェストを extend した
- このリポジトリのほかのプログラムが extend するのは PCR16 だけなので、それらが原因ではない。

### 原因の候補(未確定)

1. **再起動で TPM がリセットされず、前回の起動の PCR 値が引き継がれている。** SoC だけが再起動して、SPI の TPM はリセットされない場合がある。`/dev/tpmrm0` の日付は Nov 12 14:09 だった。
2. **U-Boot より前の段階(ブート ROM や OpenSBI など)が、ログに記録せずに PCR0〜7 を extend している。**

## 次に試すこと

1. **電源を完全に落としてから**起動し、すぐに再実行する。L2 が合格すれば候補1、まだ一致しなければ候補2の可能性が高い。
2. P550 に tpm2-tools があれば、`tpm2_eventlog` の末尾に出る PCR 値と `tpm2_pcrread sha256:0,2` を比べる。このプログラムとは別の実装で同じことを確かめられる。
3. **E3**:中間 CA(上の AIA の URL)と Infineon の ECC ルート CA を `VERIFIER_ARGS="--ca … --ca …"` で渡す。

## このディレクトリの中身

| ファイル | 内容 |
|---|---|
| `log.txt` | `run-p550.sh` の全出力。ユーザー名とホストは `<user>`・`<p550>` に置き換えてある |
| `keys/` | Attester → Verifier に渡したもの:EK・AK の公開鍵、AK の Name、EK 証明書、`info.txt` |
| `chal/` | Verifier → Attester に渡したもの:credential 4種類、nonce 2つ |
| `st/` | Verifier の手元に残したもの:credential の平文、nonce、AK |
| `resp/` | Attester → Verifier に渡したもの:ActivateCredential の結果、Quote 2回分、PCR 値、イベントログ |

このディレクトリだけを使って、Verifier の判定を再現できる(同じ PASS 19 / FAIL 1 になることを確認済み)。

```sh
./verifier verify reports/p550-20261113-112800/resp --state reports/p550-20261113-112800/st
```
