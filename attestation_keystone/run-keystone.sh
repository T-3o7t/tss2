#!/bin/bash
# WSL(Verifier)から Keystone の QEMU ゲスト(Attester)を SSH で操作し、
# 一連のテストを実行する。
#
# 使い方: ./run-keystone.sh            (先に ./build-keystone.sh でビルドしておく)
# 環境変数:
#   KEYSTONE_DIR   keystone(既定 ~/github/keystone)
#   KEYSTONE_PORT  ゲストの ssh を転送したポート(既定 9821)
#   TPM_DIR        swtpm の状態を置く場所(既定 /tmp/emulated_tpm)
#   BOOT_TIMEOUT   ssh がつながるまで待つ秒数(既定 600)
#   ATTESTER_ARGS  attester に足すオプション
#   VERIFIER_ARGS  verifier challenge に足すオプション
#
# ゲストには、rootfs に入っている root の鍵(id-rsa)で入るので、
# パスワードは要らない。
# QEMU と swtpm は、動いていなければこのスクリプトが起動し、最後に止める。
# すでに動いていれば、それを使い、止めない。
# 結果: results/keystone-日時/ に keys・chal・st・resp と log.txt、qemu.log を残す
# 終了コード: 0=すべて合格、1=不合格あり、2=途中で止まった
set -u -o pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
KEYSTONE_DIR=${KEYSTONE_DIR:-$HOME/github/keystone}
BR="$KEYSTONE_DIR/build-generic64/buildroot.build"
KEYSTONE_PORT=${KEYSTONE_PORT:-9821}
TPM_DIR=${TPM_DIR:-/tmp/emulated_tpm}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-600}
ATTESTER_ARGS=${ATTESTER_ARGS:-}
VERIFIER_ARGS=${VERIFIER_ARGS:-}
BUILD="$HERE/build"
GDIR=/root/tss2-attest
HOST=root@localhost

RES="$HERE/results/keystone-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RES"
exec > >(tee -a "$RES/log.txt") 2>&1

TMP=$(mktemp -d)
cp "$BR/target/root/.ssh/id-rsa" "$TMP/key" 2>/dev/null && chmod 600 "$TMP/key"
SSH_OPTS=(-p "$KEYSTONE_PORT" -i "$TMP/key" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5
          -o BatchMode=yes)
SCP_OPTS=(-P "$KEYSTONE_PORT" -i "$TMP/key" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -q)
QEMU_PID=
SWTPM_PID=

gssh() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

cleanup() {
    if [ -n "$QEMU_PID" ]; then
        gssh 'sync' 2>/dev/null || true
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    [ -n "$SWTPM_PID" ] && kill "$SWTPM_PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

SUMMARY=()
WORST=0

run_step() {
    local name=$1 rc=0
    shift
    echo
    echo "######## $name"
    "$@" || rc=$?
    SUMMARY+=("$(printf '%-34s %d' "$name" "$rc")")
    [ "$rc" -gt "$WORST" ] && WORST=$rc
    return "$rc"
}

finish() {
    echo
    echo "######## まとめ"
    printf '%s\n' "${SUMMARY[@]}"
    echo "結果の保存先: $RES"
    exit "$WORST"
}

stop() {
    echo "中止: $1"
    WORST=2
    finish
}

[ -f "$TMP/key" ] || stop "$BR/target/root/.ssh/id-rsa が無い"
for f in tss2-attester tee-attest-eapp eyrie-rt loader.bin enclave.refv sm-pubkey.hex; do
    [ -f "$BUILD/$f" ] || stop "$BUILD/$f が無い(先に ./build-keystone.sh)"
done
echo "Keystone QEMU: ssh localhost:$KEYSTONE_PORT  swtpm: $TPM_DIR"
echo "結果: $RES"

# ---- QEMU ----
echo
echo "######## QEMU の起動"
if ssh-keyscan -p "$KEYSTONE_PORT" -T 2 localhost >/dev/null 2>&1; then
    echo "localhost:$KEYSTONE_PORT で動いている QEMU を使う(止めない)"
else
    mkdir -p "$TPM_DIR"
    if ! [ -S "$TPM_DIR/swtpm-sock" ] ||
        ! pgrep -f "swtpm socket.*$TPM_DIR/swtpm-sock" >/dev/null; then
        rm -f "$TPM_DIR/swtpm-sock"
        swtpm socket --tpm2 --tpmstate dir="$TPM_DIR" \
            --ctrl type=unixio,path="$TPM_DIR/swtpm-sock" \
            --log level=20,file="$TPM_DIR/swtpm.log" &
        SWTPM_PID=$!
        for _ in $(seq 50); do [ -S "$TPM_DIR/swtpm-sock" ] && break; sleep 0.1; done
        echo "swtpm を起動した (pid $SWTPM_PID)"
    fi
    # keystone の make run(mkutils/plat/generic/run.mk)と同じ起動方法
    "$BR/host/bin/qemu-system-riscv64" -m 2G -smp 4 -nographic \
        -machine virt,rom="$BR/images/bootrom.bin" \
        -bios "$BR/images/fw_payload.elf" \
        -drive file="$BR/images/rootfs.ext2",format=raw,id=hd0 \
        -device virtio-blk-device,drive=hd0 \
        -netdev "user,id=net0,net=192.168.100.1/24,dhcpstart=192.168.100.128,hostfwd=tcp::${KEYSTONE_PORT}-:22" \
        -device virtio-net-device,netdev=net0 \
        -device virtio-rng-pci \
        -chardev socket,id=chrtpm,path="$TPM_DIR/swtpm-sock" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm \
        < /dev/null > "$RES/qemu.log" 2>&1 &
    QEMU_PID=$!
    echo "QEMU を起動した (pid $QEMU_PID、コンソールは $RES/qemu.log)"
fi

echo "ssh がつながるのを待つ(最大 ${BOOT_TIMEOUT} 秒)"
start=$(date +%s)
until gssh true 2>/dev/null; do
    [ -n "$QEMU_PID" ] && ! kill -0 "$QEMU_PID" 2>/dev/null &&
        stop "QEMU が終了した($RES/qemu.log を参照)"
    [ $(( $(date +%s) - start )) -ge "$BOOT_TIMEOUT" ] && stop "ssh がつながらない"
    sleep 5
done
echo "つながった($(( $(date +%s) - start )) 秒)"

# ---- 転送 ----
prepare_guest() {
    gssh "uname -m && (lsmod | grep -q keystone_driver || modprobe keystone-driver) &&
          ls -l /dev/keystone_enclave /dev/tpmrm0 && mkdir -p $GDIR" &&
        scp "${SCP_OPTS[@]}" "$BUILD/tss2-attester" "$BUILD/tee-attest-eapp" \
            "$BUILD/eyrie-rt" "$BUILD/loader.bin" "$HOST:$GDIR/" &&
        gssh "chmod 755 $GDIR/tss2-attester"
}
run_step "転送(enclave・attester)" prepare_guest ||
    stop "ゲストの準備ができない(keystone-driver・/dev/tpmrm0 を確かめる)"

ATT="$GDIR/tss2-attester --tcti device:/dev/tpmrm0 --tee $GDIR $ATTESTER_ARGS"

# ---- 1. probe・keys ----
run_step "1. probe・keys(ゲスト)" gssh \
    "cd $GDIR && rm -rf run && mkdir run && $ATT probe; $ATT keys run/keys"
gssh "test -f $GDIR/run/keys/ak.pub" || stop "keys の出力が無い"
scp "${SCP_OPTS[@]}" -r "$HOST:$GDIR/run/keys" "$RES/" || stop "keys を持ってこられない"

# ---- 2. challenge ----
# shellcheck disable=SC2086
run_step "2. challenge(WSL)" "$HERE/bin/verifier" challenge "$RES/keys" \
    "$RES/chal" --state "$RES/st" --sm-pubkey "$BUILD/sm-pubkey.hex" \
    --enclave-ref "$BUILD/enclave.refv" $VERIFIER_ARGS
[ -f "$RES/chal/nonce1.bin" ] || stop "challenge を作れなかった"
scp "${SCP_OPTS[@]}" -r "$RES/chal" "$HOST:$GDIR/run/" || stop "chal を送れない"

# ---- 3. respond ----
run_step "3. respond(ゲスト)" gssh "cd $GDIR && $ATT respond run/chal run/resp"
gssh "test -f $GDIR/run/resp/ak.name" || stop "respond の出力が無い"
scp "${SCP_OPTS[@]}" -r "$HOST:$GDIR/run/resp" "$RES/" || stop "resp を持ってこられない"

# ---- 4. verify ----
run_step "4. verify(WSL)" "$HERE/bin/verifier" verify "$RES/resp" --state "$RES/st"

cp "$BUILD/enclave.refv" "$BUILD/sm-pubkey.hex" "$RES/"
finish
