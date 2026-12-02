#!/bin/bash
# WSL(Verifier)から P550(Attester)を SSH で操作し、一連のテストを実行する。
#
# 使い方: ./run-p550.sh user@host
# 環境変数:
#   P550_DIR       P550 側の作業ディレクトリ(既定 attestation_p550、ホームからの相対)
#   TCTI           P550 の TPM(既定 device:/dev/tpmrm0)
#   ATTESTER_ARGS  attester に足すオプション(例 --ak-handle 0x81000100)
#   VERIFIER_ARGS  verifier challenge に足すオプション(例 --ca infineon.pem)
#
# パスワード入力: SSH 1回(ControlMaster で接続を1本にまとめる)、
#                sudo 2回(P550 での keys まで / respond)
# 結果: results/p550-日時/ に keys・chal・st・resp と log.txt を残す
# 終了コード: 0=すべて合格、1=不合格あり、2=途中で止まった
set -u -o pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 1 ] || { echo "usage: $0 user@host" >&2; exit 2; }
HOST=$1
P550_DIR=${P550_DIR:-attestation_p550}
TCTI=${TCTI:-device:/dev/tpmrm0}
ATTESTER_ARGS=${ATTESTER_ARGS:-}
VERIFIER_ARGS=${VERIFIER_ARGS:-}

RES="$HERE/results/p550-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RES"
exec > >(tee -a "$RES/log.txt") 2>&1

TMP=$(mktemp -d)
CP="$TMP/cm"
SSH=(ssh -o ControlPath="$CP")
cleanup() {
    "${SSH[@]}" -O exit "$HOST" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

SUMMARY=()
WORST=0

# run_step 名前 コマンド...: 見出しと終了コードを記録する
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

ATT="./bin/attester --tcti $TCTI $ATTESTER_ARGS"
# 1回の ssh -t の中なら sudo の認証はキャッシュされる。root で作った出力は
# scp・削除できるように chown しておく
REMOTE_CHOWN="sudo chown -R \$(id -un) run"

echo "P550: $HOST:$P550_DIR  TCTI: $TCTI"
echo "結果: $RES"

# ---- 準備 ----
echo
echo "######## SSH 接続(パスワードを1回入力)"
ssh -fN -o ControlMaster=yes -o ControlPersist=10m -o ControlPath="$CP" \
    "$HOST" || stop "P550 に SSH で接続できない"

run_step "verifier のビルド(WSL)" make -s -C "$HERE" bin/verifier ||
    stop "verifier をビルドできない"

prepare_remote() {
    "${SSH[@]}" "$HOST" "mkdir -p $P550_DIR" &&
        (cd "$HERE" && rsync -a -e "ssh -o ControlPath=$CP" \
            --delete Makefile common attester verifier "$HOST:$P550_DIR/") &&
        "${SSH[@]}" "$HOST" "cd $P550_DIR && make -s bin/attester &&
            uname -m && ls -l /dev/tpmrm0"
}
run_step "転送と attester のビルド(P550)" prepare_remote ||
    stop "P550 でビルドできないか、/dev/tpmrm0 が無い"

# ---- 1. probe・keys(P550)----
run_step "1. probe・keys(P550、sudo)" "${SSH[@]}" -t "$HOST" \
    "cd $P550_DIR && rm -rf run && mkdir run &&
     sudo $ATT probe; sudo $ATT keys run/keys; rc=\$?; $REMOTE_CHOWN; exit \$rc"
"${SSH[@]}" "$HOST" "test -f $P550_DIR/run/keys/ak.pub" ||
    stop "keys の出力が無い"
scp -q -o ControlPath="$CP" -r "$HOST:$P550_DIR/run/keys" "$RES/" ||
    stop "keys を持ってこられない"

# ---- 2. challenge(WSL)----
# shellcheck disable=SC2086  # VERIFIER_ARGS は空白で分けて渡す
run_step "2. challenge(WSL)" "$HERE/bin/verifier" challenge "$RES/keys" \
    "$RES/chal" --state "$RES/st" $VERIFIER_ARGS
[ -f "$RES/chal/nonce1.bin" ] || stop "challenge を作れなかった"
scp -q -o ControlPath="$CP" -r "$RES/chal" "$HOST:$P550_DIR/run/" ||
    stop "chal を送れない"

# ---- 3. respond(P550)----
run_step "3. respond(P550、sudo)" "${SSH[@]}" -t "$HOST" \
    "cd $P550_DIR && sudo $ATT respond run/chal run/resp; rc=\$?;
     $REMOTE_CHOWN; exit \$rc"
"${SSH[@]}" "$HOST" "test -f $P550_DIR/run/resp/ak.name" ||
    stop "respond の出力が無い"
scp -q -o ControlPath="$CP" -r "$HOST:$P550_DIR/run/resp" "$RES/" ||
    stop "resp を持ってこられない"

# ---- 4. verify(WSL)----
run_step "4. verify(WSL)" "$HERE/bin/verifier" verify "$RES/resp" \
    --state "$RES/st"

finish
