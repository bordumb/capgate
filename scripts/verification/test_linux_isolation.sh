#!/bin/sh
# Run as root inside a disposable Linux VM or container with daemon, nobody and su.
set -eu
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || exit 2
test "$(id -u daemon)" != "$(id -u nobody)"
umask 077
dir=$(mktemp -d /tmp/capgate.XXXXXXXX)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi; rm -rf "$dir"' EXIT
cp "${CAPGATE_BIN:-target/release/capgate}" "$dir/capgate"
cd "$dir"
chmod 755 . capgate
mkdir gw caller witness ipc
chown daemon gw ipc
chown nobody caller
chgrp "$(id -g nobody)" ipc
chmod 2750 ipc
as_gateway() { su -s /bin/sh daemon -c "umask 077; ./capgate $*"; }
as_caller() { su -s /bin/sh nobody -c "$1"; }
now=$(date +%s)
start=$((now-60))
end=$((now+900))
deployment="--audience test --workspace 1234567890abcdef1234567890abcdef"
gateway="$deployment --state gw/db --workspace-dir gw/ws --gateway-key gw/signer"
as_gateway 'keygen --suite hybrid --out-key gw/signer --out-pub gw/signer.pub'
as_caller 'umask 077; ./capgate keygen --suite hybrid --out-key caller/leaf --out-pub caller/leaf.pub'
./capgate keygen --suite hybrid --out-key witness/root --out-pub gw/root.pub
chown daemon gw/root.pub
su -s /bin/sh daemon -c 'mkdir -p gw/ws/src; echo mediated >gw/ws/src/hello; echo private >gw/ws/private'
provisioned=$(as_gateway "provision $deployment --mode enforced --profile default --epoch 1 --valid-from $start --valid-until $end --root-pub gw/root.pub --gateway-pub gw/signer.pub --state gw/db --workspace-dir gw/ws --out-policy gw/policy --out-trust gw/trust")
# Retain the initial policy independently of subsequent gateway exports.
printf '1 %s %s %s\n' "${provisioned##*policy_digest=}" "$start" "$end" > witness/windows
for file in gw/policy gw/trust; do
    size=$(wc -c < "$file")
    for shift in 0 8 16 24; do
        printf '%b' "\\0$(printf '%03o' "$(( (size >> shift) & 255 ))")"
    done
    cat "$file"
done >witness/history
# shellcheck disable=SC2086
./capgate grant $deployment --root-key witness/root --child-pub caller/leaf.pub --scope src \
  --match prefix --mask 1 --not-before "$start" --exp "$end" --out caller/chain
cp gw/signer.pub caller/gateway.pub
chown nobody caller/chain caller/gateway.pub
as_gateway "serve $gateway --socket ipc/sock --socket-mode 0660 --max-requests 6" &
pid=$!
tries=0
until test -S ipc/sock; do
    tries=$((tries+1))
    [ "$tries" -lt 100 ] || exit 1
    sleep 0.05
done
for item in gw/ws/src/hello gw/ws/private gw/db gw/signer witness/root witness/history; do
    test -s "$item"
    as_caller "test ! -r '$item' && test ! -w '$item'"
done
as_caller 'test ! -x gw && test ! -w ipc && test -w ipc/sock'
as_caller 'echo readable > caller/control'
test "$(as_caller 'cat caller/control')" = readable
for item in gw/ws/src/hello gw/ws/private; do
    if as_caller "LC_ALL=C cat '$item'" >witness/native.out 2>witness/native.err; then
        echo "Unexpected native read of $item" >&2
        exit 1
    fi
    test ! -s witness/native.out
    grep -q 'Permission denied' witness/native.err
done
echo 'Separate principals confirmed. Caller can reach the socket only.'
read_via_proxy() {
    as_caller './capgate mcp-proxy --socket ipc/sock --gateway-pub caller/gateway.pub --chain caller/chain --leaf-key caller/leaf' <<MESSAGES
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/hello"}}}
$1
MESSAGES
}
before=$(read_via_proxy '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"private"}}}')
echo "$before" | grep 'mediated'
echo "$before" | grep 'ResourceDenied'
./capgate revoke --issuer-key witness/root --target-chain caller/chain --index 0 --policy gw/policy --out witness/revocation
./capgate submit-revoke --socket ipc/sock --gateway-pub gw/signer.pub --issuer-key witness/root --revocation witness/revocation
read_via_proxy '' | grep 'Revoked'
wait "$pid"
pid=
as_gateway "checkpoint $gateway --out-anchor gw/head --export-jsonl gw/log --export-sidecar gw/sidecar"
mv gw/head witness/head
as_caller 'test ! -r gw/log && test ! -r witness/head'
# shellcheck disable=SC2086
./capgate verify-receipt $deployment --jsonl gw/log --sidecar gw/sidecar --trusted-history witness/history \
  --effective-intervals witness/windows --anchor witness/head --require-final-anchor |
  grep 'allowed=1 denied=2 revoked=1 succeeded=1 .*pending=0 .*anchored=true unanchored_suffix=0'
