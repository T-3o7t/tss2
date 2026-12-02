> このディレクトリは `~/github/riv` の `verifier/third_party/keystone-crypto` をそのままコピーしたもの。
> attestation_keystone では `tv_keystone.c`(T2)が使う。下の説明の「Verifier」は riv のもの。

# keystone-crypto — Keystone SDK由来のEd25519(SHA3変種)検証コード

Keystone SDK(`$KEYSTONE_DIR/sdk`)からコピーした署名検証コード。
出所: `sdk/src/verifier/ed25519/{fe,ge,sc,verify}.c`、
`sdk/include/verifier/ed25519/*.h`、`sdk/src/common/sha3.c`。
ライセンスは同梱の `LICENSE`(BSD 3-Clause、Regents of the University of
California)。

**なぜ同梱するか**: KeystoneのSM/bootromが使うEd25519は、内部ハッシュを
SHA-512から**SHA3-512に置き換えた非標準変種**であり(`verify.c` が
`common/sha3.h` を使う)、OpenSSL等の標準Ed25519実装では署名検証できない
(2026-08、QEMU実機で確認)。Verifierの `appraise_keystone()`
(format=2の署名チェーン検証)はこの実装を使う。

更新する場合はKeystoneフォークの同パスから再コピーする。検証(verify)に
必要なファイルのみを持ち、署名・鍵生成(sign.c / keypair.c)は含めない。
