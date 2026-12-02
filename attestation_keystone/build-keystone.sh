#!/bin/sh
# Keystone の QEMU ゲストで動かすもの(enclave と attester)をビルドし、build/ に置く。
#
# 1. CMakeLists.txt と、eapp/・common/・attester/ のうち必要なソースを
#    $KEYSTONE_DIR/examples/tss2-attest/ に同じ並びでコピーする(毎回作り直す)
# 2. $KEYSTONE_DIR/examples/CMakeLists.txt に add_subdirectory(tss2-attest) を
#    マーカー付きで足す(何度実行しても1回だけ)。keystone では
#    feature/tani/test-program ブランチにコミットしてあるので、通常は何もしない
# 3. keystone-examples を作り直す(rootfs のイメージは作り直さない。
#    ゲストへは run-keystone.sh が scp で送る)
# 4. tss2-attester・tee-attest-eapp・eyrie-rt・loader.bin を build/ に集め、
#    enclave の測定値(build/enclave.refv)を measure-keystone で計算する
# 5. SM のデバイス公開鍵(QEMU のテスト鍵)を build/sm-pubkey.hex に取り出す
#
# keystone のツリーに書き込むのは、examples/tss2-attest/ と、
# examples/CMakeLists.txt のマーカーの行だけ。どちらも keystone の
# feature/tani/test-program ブランチにコミットしてある。master には
# 書き込まないので、keystone で master をチェックアウトしていたら止まる。
# ソースを変えたら、keystone 側でその差分をブランチにコミットする。
# 環境変数: KEYSTONE_DIR(既定 ~/github/keystone)、
#           KEYSTONE_BRANCH(既定 feature/tani/test-program。表示に使う)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
KEYSTONE_DIR=${KEYSTONE_DIR:-$HOME/github/keystone}
BUILDDIR="$KEYSTONE_DIR/build-generic64"
OUT="$HERE/build"
DEST="$KEYSTONE_DIR/examples/tss2-attest"
CML="$KEYSTONE_DIR/examples/CMakeLists.txt"
MARKER="# >>> tss2-attest (tss2/attestation_keystone/build-keystone.sh が管理。手で編集しない)"

[ -d "$BUILDDIR/buildroot.build" ] || {
    echo "build-keystone: Keystone がビルドされていない ($BUILDDIR)。先に make -C $KEYSTONE_DIR" >&2
    exit 1; }

# master には書き込まない
BRANCH=$(git -C "$KEYSTONE_DIR" branch --show-current 2>/dev/null || true)
if [ "$BRANCH" = master ] || [ "$BRANCH" = main ]; then
    echo "build-keystone: keystone が $BRANCH をチェックアウトしている。" >&2
    echo "  git -C $KEYSTONE_DIR checkout ${KEYSTONE_BRANCH:-feature/tani/test-program} をしてから実行する" >&2
    exit 1
fi

# Buildroot は PATH に空白があるのを嫌うので、WSL の Windows 側の PATH を外す
PATH="$(printf '%s' "$PATH" | tr ':' '\n' | grep -v ' ' | paste -sd:)"
export PATH

# 1. ソースのコピー
rm -rf "$DEST"
mkdir -p "$DEST/eapp" "$DEST/common" "$DEST/attester"
cp "$HERE/CMakeLists.txt" "$DEST/"
cp "$HERE/eapp/tee_attest.c" "$DEST/eapp/"
for f in common.c common.h xfer.c xfer.h report.c report.h keycheck.c keycheck.h \
         sha256.c sha256.h tee.h keystone_tee.h; do
    cp "$HERE/common/$f" "$DEST/common/"
done
for f in att_main.c attester.c attester.h tee_backend.h tee_keystone.cpp; do
    cp "$HERE/attester/$f" "$DEST/attester/"
done
echo "build-keystone: ソースを $DEST にコピーした" >&2

# 2. add_subdirectory
if ! grep -qF "$MARKER" "$CML"; then
    # examples/tss2-attest/ が無い(build-keystone.sh を実行していない)ときは飛ばす
    cat >> "$CML" <<EOM

$MARKER
if(EXISTS "\${CMAKE_CURRENT_SOURCE_DIR}/tss2-attest/CMakeLists.txt")
  add_subdirectory(tss2-attest)
endif()
# <<< tss2-attest
EOM
    echo "build-keystone: $CML に tss2-attest を足した" >&2
fi

# 3. examples の再ビルド(content-hash の版が変わらない場合があるので rebuild を指定)
BUILDROOT_TARGET=keystone-examples-rebuild make -C "$KEYSTONE_DIR"

# 4. 生成物を集める(版ごとのビルドディレクトリが複数あれば、新しいものを使う)
EXDIR=$(ls -td "$BUILDDIR"/buildroot.build/build/keystone-examples-*/ | head -1)
[ -f "$EXDIR/tss2-attest/tss2-attester" ] || {
    echo "build-keystone: $EXDIR/tss2-attest/tss2-attester が無い($BUILDDIR/build.log を参照)" >&2
    exit 1; }
mkdir -p "$OUT"
for f in tss2-attester tee-attest-eapp eyrie-rt loader.bin; do
    cp "$EXDIR/tss2-attest/$f" "$OUT/"
done
make -s -C "$HERE" bin/measure-keystone
"$HERE/bin/measure-keystone" "$OUT/tee-attest-eapp" "$OUT/eyrie-rt" "$OUT/loader.bin" \
    > "$OUT/enclave.refv"
echo "build-keystone: $OUT/enclave.refv ($(cut -c1-16 "$OUT/enclave.refv")...)" >&2

# 5. SM のデバイス公開鍵(QEMU のテスト鍵。公開されている)
sed -n '/_sanctum_dev_public_key/,/};/p' \
    "$KEYSTONE_DIR/sdk/include/verifier/test_dev_key.h" |
    grep -o '0x[0-9a-fA-F][0-9a-fA-F]' | sed 's/0x//' | tr -d '\n' \
    > "$OUT/sm-pubkey.hex"
[ "$(wc -c < "$OUT/sm-pubkey.hex")" -eq 64 ] || {
    echo "build-keystone: SM のデバイス公開鍵を取り出せない" >&2; exit 1; }
echo "build-keystone: $OUT/sm-pubkey.hex" >&2
echo "build-keystone: 完了" >&2
