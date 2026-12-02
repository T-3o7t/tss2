#!/bin/sh
# OP-TEE の QEMU ゲストで動かすもの(TA と attester)をビルドし、build/ に置く。
#
# 1. attestation PTA(CFG_ATTESTATION_PTA=y)が optee_os にあるか確かめる
# 2. TA: ta/ と common/tee.h を build/ta にコピーし、Buildroot の出力にある
#    TA devkit(export-ta_rv64)でビルドする
# 3. attester: Buildroot の RISC-V ツールチェーンと sysroot
#    (libtss2・libteec)でビルドする
# 4. build/ta.refv: .ta ファイルのオフセット 20 の 32B(TA の署名付きヘッダの
#    digest。attestation PTA が返す値と同じ)を Reference Value にする
#
# buildroot_optee のツリーには書き込まない(読むだけ)。
# 環境変数: OPTEE_BUILDROOT_DIR(既定 ~/github/buildroot_optee)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
B=${OPTEE_BUILDROOT_DIR:-$HOME/github/buildroot_optee}
OPTEE_OS_BUILD="$B/output/build/optee-os-custom"
TA_DEV_KIT_DIR="$OPTEE_OS_BUILD/out/export-ta_rv64"
HOSTBIN="$B/output/host/bin"
SYSROOT="$B/output/host/riscv64-buildroot-linux-gnu/sysroot"
CROSS_COMPILE=riscv64-linux-
OUT="$HERE/build"
TA_UUID=6c40fc2e-cc46-49b4-a9e6-76764a116057

[ -f "$TA_DEV_KIT_DIR/mk/ta_dev_kit.mk" ] || {
    echo "build-optee: TA devkit が無い ($TA_DEV_KIT_DIR)。先に $B をビルドする" >&2
    exit 1; }
[ -x "$HOSTBIN/${CROSS_COMPILE}gcc" ] || {
    echo "build-optee: ツールチェーンが無い ($HOSTBIN/${CROSS_COMPILE}gcc)" >&2; exit 1; }

# 1. attestation PTA
grep -q '^CFG_ATTESTATION_PTA=y' "$OPTEE_OS_BUILD/out/conf.mk" 2>/dev/null || {
    cat >&2 <<EOM
build-optee: optee_os に attestation PTA(CFG_ATTESTATION_PTA)が組み込まれていない。
  $B/.config の BR2_TARGET_OPTEE_OS_ADDITIONAL_VARIABLES に CFG_ATTESTATION_PTA=y を
  足して、make optee-os-rebuild uboot-rebuild && make を実行してから、やり直す。
EOM
    exit 1; }

# Buildroot は PATH に空白があるのを嫌うので、WSL の Windows 側の PATH を外す
PATH="$HOSTBIN:$(printf '%s' "$PATH" | tr ':' '\n' | grep -v ' ' | paste -sd:)"
export PATH

# 2. TA(毎回作り直す)
rm -rf "$OUT/ta"
mkdir -p "$OUT/ta/common"
cp -r "$HERE/ta/." "$OUT/ta/"
cp "$HERE/common/tee.h" "$OUT/ta/common/"
make -C "$OUT/ta" CROSS_COMPILE="$CROSS_COMPILE" \
    TA_DEV_KIT_DIR="$TA_DEV_KIT_DIR" O=out
cp "$OUT/ta/out/$TA_UUID.ta" "$OUT/"
echo "build-optee: $OUT/$TA_UUID.ta" >&2

# 3. attester
make -C "$HERE" attester-guest GUEST_CC="${CROSS_COMPILE}gcc" \
    SYSROOT="$SYSROOT" OUT="$OUT"
echo "build-optee: $OUT/attester" >&2

# 4. Reference Value
DIGEST=$(od -An -v -tx1 -j20 -N32 "$OUT/$TA_UUID.ta" | tr -d ' \n')
[ "${#DIGEST}" -eq 64 ] || { echo "build-optee: digest を取り出せない" >&2; exit 1; }
echo "sha256:$DIGEST" > "$OUT/ta.refv"
echo "build-optee: $OUT/ta.refv ($DIGEST)" >&2
