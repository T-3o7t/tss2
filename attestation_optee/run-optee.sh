#!/bin/bash
# WSL(Verifier)から OP-TEE の QEMU ゲスト(Attester)を SSH で操作し、
# 一連のテストを実行する。
#
# 使い方: ./run-optee.sh            (先に ./build-optee.sh でビルドしておく)
# 環境変数:
#   OPTEE_BUILDROOT_DIR  buildroot_optee(既定 ~/github/buildroot_optee)
#   SSH_PORT             ゲストの ssh を転送したポート(既定 2200)
#   GUEST_PASS           ゲストの root のパスワード(既定 sifive。
#                        公開鍵を登録してあれば使わない)
#   TPM_DIR              swtpm の状態を置く場所(既定 /tmp/emulated_tpm_optee)
#   BOOT_TIMEOUT         ssh がつながるまで待つ秒数(既定 600)
#   ATTESTER_ARGS        attester に足すオプション
#   VERIFIER_ARGS        verifier challenge に足すオプション
#
# QEMU と swtpm は、動いていなければこのスクリプトが起動し、最後に止める。
# すでに動いていれば、それを使い、止めない。
# 結果: results/optee-日時/ に keys・chal・st・resp と log.txt、qemu.log を残す
# 終了コード: 0=すべて合格、1=不合格あり、2=途中で止まった
set -u -o pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
B=${OPTEE_BUILDROOT_DIR:-$HOME/github/buildroot_optee}
SSH_PORT=${SSH_PORT:-2200}
GUEST_PASS=${GUEST_PASS:-sifive}
TPM_DIR=${TPM_DIR:-/tmp/emulated_tpm_optee}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-600}
ATTESTER_ARGS=${ATTESTER_ARGS:-}
VERIFIER_ARGS=${VERIFIER_ARGS:-}
BUILD="$HERE/build"
TA_UUID=6c40fc2e-cc46-49b4-a9e6-76764a116057
GDIR=/root/tss2-attest
HOST=root@localhost

RES="$HERE/results/optee-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RES"
exec > >(tee -a "$RES/log.txt") 2>&1

TMP=$(mktemp -d)
CP="$TMP/cm"
# パスワードは SSH_ASKPASS で渡す(端末からの入力は不要)
printf '#!/bin/sh\necho "%s"\n' "$GUEST_PASS" > "$TMP/askpass"
chmod 700 "$TMP/askpass"
SSH_OPTS=(-p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=5 -o ControlPath="$CP")
SCP_OPTS=(-P "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ControlPath="$CP" -q)
QEMU_PID=
SWTPM_PID=

gssh() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

cleanup() {
    if [ -n "$QEMU_PID" ]; then
        gssh 'sync' 2>/dev/null || true
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    ssh "${SSH_OPTS[@]}" -O exit "$HOST" 2>/dev/null || true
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

for f in attester "$TA_UUID.ta" ta.refv; do
    [ -f "$BUILD/$f" ] || stop "$BUILD/$f が無い(先に ./build-optee.sh)"
done
echo "OP-TEE QEMU: ssh localhost:$SSH_PORT  swtpm: $TPM_DIR"
echo "結果: $RES"

# ---- QEMU ----
echo
echo "######## QEMU の起動"
if ssh-keyscan -p "$SSH_PORT" -T 2 localhost >/dev/null 2>&1; then
    echo "localhost:$SSH_PORT で動いている QEMU を使う(止めない)"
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
    # run-qemu.sh は QEMU を exec するので、$! は QEMU の pid になる
    SSH_PORT=$SSH_PORT TPM_DIR=$TPM_DIR \
        "$B/board/qemu/riscv64-virt-optee-tpm/run-qemu.sh" \
        < /dev/null > "$RES/qemu.log" 2>&1 &
    QEMU_PID=$!
    echo "QEMU を起動した (pid $QEMU_PID、コンソールは $RES/qemu.log)"
fi

echo "ssh がつながるのを待つ(最大 ${BOOT_TIMEOUT} 秒)"
start=$(date +%s)
until SSH_ASKPASS="$TMP/askpass" SSH_ASKPASS_REQUIRE=force \
    ssh "${SSH_OPTS[@]}" -fN -o ControlMaster=yes -o ControlPersist=30m \
    "$HOST" 2>/dev/null; do
    [ -n "$QEMU_PID" ] && ! kill -0 "$QEMU_PID" 2>/dev/null &&
        stop "QEMU が終了した($RES/qemu.log を参照)"
    [ $(( $(date +%s) - start )) -ge "$BOOT_TIMEOUT" ] && stop "ssh がつながらない"
    sleep 5
done
echo "つながった($(( $(date +%s) - start )) 秒)"

# ---- 転送 ----
prepare_guest() {
    gssh "uname -m && ls -l /dev/tee0 /dev/tpmrm0 && ps | grep -q '[t]ee-supplicant' &&
          echo 'tee-supplicant: 動いている' && mkdir -p $GDIR" &&
        scp "${SCP_OPTS[@]}" "$BUILD/attester" "$HOST:$GDIR/" &&
        scp "${SCP_OPTS[@]}" "$BUILD/$TA_UUID.ta" "$HOST:/lib/optee_armtz/" &&
        gssh "chmod 755 $GDIR/attester && chmod 444 /lib/optee_armtz/$TA_UUID.ta"
}
run_step "転送(TA・attester)" prepare_guest ||
    stop "ゲストの準備ができない(/dev/tee0・/dev/tpmrm0・tee-supplicant を確かめる)"

ATT="$GDIR/attester --tcti device:/dev/tpmrm0 $ATTESTER_ARGS"

# ---- 1. probe・keys ----
run_step "1. probe・keys(ゲスト)" gssh \
    "cd $GDIR && rm -rf run && mkdir run && $ATT probe; $ATT keys run/keys"
gssh "test -f $GDIR/run/keys/ak.pub" || stop "keys の出力が無い"
scp "${SCP_OPTS[@]}" -r "$HOST:$GDIR/run/keys" "$RES/" || stop "keys を持ってこられない"

# ---- 2. challenge ----
# shellcheck disable=SC2086
run_step "2. challenge(WSL)" "$HERE/bin/verifier" challenge "$RES/keys" \
    "$RES/chal" --state "$RES/st" --ta-ref "$BUILD/ta.refv" $VERIFIER_ARGS
[ -f "$RES/chal/nonce1.bin" ] || stop "challenge を作れなかった"
scp "${SCP_OPTS[@]}" -r "$RES/chal" "$HOST:$GDIR/run/" || stop "chal を送れない"

# ---- 3. respond ----
run_step "3. respond(ゲスト)" gssh "cd $GDIR && $ATT respond run/chal run/resp"
gssh "test -f $GDIR/run/resp/ak.name" || stop "respond の出力が無い"
scp "${SCP_OPTS[@]}" -r "$HOST:$GDIR/run/resp" "$RES/" || stop "resp を持ってこられない"

# ---- 4. verify ----
run_step "4. verify(WSL)" "$HERE/bin/verifier" verify "$RES/resp" --state "$RES/st"

cp "$BUILD/ta.refv" "$RES/"
finish
