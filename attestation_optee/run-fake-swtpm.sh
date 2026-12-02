#!/bin/sh
# 使い捨ての swtpm 1台と偽の TEE(tee_fake.c)で、4ステップを順に実行する。
# QEMU に持っていく前に、受け渡しの手順と Verifier の判定を確かめるためのもの。
# 使い方: ./run-fake-swtpm.sh(make run から呼ぶ)
# 環境変数: SWTPM_PORT(既定 2321)、ATTESTER_ARGS、VERIFIER_ARGS
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${SWTPM_PORT:-2321}

command -v swtpm >/dev/null || { echo "swtpm が必要" >&2; exit 1; }
[ -x "$HERE/bin/attester-fake" ] && [ -x "$HERE/bin/verifier" ] ||
    { echo "先に make bin/verifier bin/attester-fake を実行" >&2; exit 1; }

TMP=$(mktemp -d)
PID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

mkdir "$TMP/tpm" "$TMP/tee"
swtpm socket --tpm2 --tpmstate dir="$TMP/tpm" \
    --server type=tcp,port="$PORT" --ctrl type=tcp,port=$((PORT + 1)) \
    --flags not-need-init,startup-clear &
PID=$!
sleep 0.5

# 偽の TA の digest(tee_fake.c の FAKE_TA_ID の SHA-256)
printf 'sha256:%s\n' "$(printf '%s' 'tss2-attest fake TA' | sha256sum | cut -d' ' -f1)" \
    > "$TMP/ta.refv"

TCTI="swtpm:host=127.0.0.1,port=$PORT"
ATT="$HERE/bin/attester-fake --tcti $TCTI --tee $TMP/tee --eventlog $TMP/no-eventlog ${ATTESTER_ARGS:-}"
VF="$HERE/bin/verifier --state $TMP/state"
RC=0

echo "######## 1. attester probe"
$ATT probe || RC=1
echo
echo "######## 2. attester keys"
$ATT keys "$TMP/keys" || RC=1
echo
echo "######## 3. verifier challenge"
$VF challenge "$TMP/keys" "$TMP/chal" --ta-ref "$TMP/ta.refv" ${VERIFIER_ARGS:-} || RC=1
echo
echo "######## 4. attester respond"
$ATT respond "$TMP/chal" "$TMP/resp" || RC=1
echo
echo "######## 5. verifier verify"
$VF verify "$TMP/resp" || RC=1
exit $RC
