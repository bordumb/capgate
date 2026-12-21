#!/bin/sh
# Commands in single quotes expand inside the isolated shell.
# shellcheck disable=SC2016
# Disposable Linux VM ONLY. Requires root, /dev/fuse, static BusyBox and two test identities.
set -eu
test "$(id -u)" = 0
test "$(uname -s)" = Linux
test -c /dev/fuse
test "$(id -u nobody)" = 65534
test "$(id -g nobody)" = 65534
test "$(id -u daemon)" != 65534
if [ "${1:-}" != private ]; then
    session=${SESSION_BIN:-integrations/sessions/target/release/capgate-session}
    gateway=${CAPGATE_BIN:-target/release/capgate}
    busybox=${BUSYBOX_STATIC:-/bin/busybox.static}
    dir=$(mktemp -d /tmp/cgfs.XXXXXXXX)
    trap 'rm -rf "$dir"' EXIT
    cp "$session" "$dir/session"
    cp "$gateway" "$dir/capgate"
    cp "$busybox" "$dir/busybox"
    cp "$0" "$dir/trial"
    if [ -n "${BROKER_BIN:-}" ]; then
        cp "$BROKER_BIN" "$dir/broker"
        cp "$(dirname "$0")/check_broker_boundary.sh" "$dir/broker-trial"
    fi
    cd "$dir"
    chmod 755 . session capgate
    if [ "$#" -gt 0 ]; then test "$1" = --; shift; fi
    rc=0
    ./session private -- /bin/sh ./trial private "$@" || rc=$?
    if [ -n "${SESSION_EVIDENCE:-}" ] && [ -f witness/verified ]; then
        case "$SESSION_EVIDENCE" in /*) ;; *) echo "absolute evidence path required" >&2; exit 1;; esac
        mkdir -m700 "$SESSION_EVIDENCE"
        cp witness/windows witness/history witness/head witness/verified witness/*.trace gw/log gw/sidecar "$SESSION_EVIDENCE"
    fi
    exit "$rc"
fi
shift
umask 077
mkdir gw witness caller ipc
chown daemon gw ipc
chgrp nobody ipc
chmod 2750 ipc
chown nobody caller
as_gateway() { su -s /bin/sh daemon -c "umask 077; exec ./capgate $*"; }
now=$(date +%s)
start=$((now-60))
end=$((now+900))
deployment="--audience test --workspace 1234567890abcdef1234567890abcdef"
gateway="$deployment --state gw/db --workspace-dir gw/ws --gateway-key gw/signer"
as_gateway 'keygen --suite hybrid --out-key gw/signer --out-pub gw/signer.pub'
./capgate keygen --suite hybrid --out-key witness/root --out-pub gw/root.pub
chown daemon gw/root.pub
mkdir gw/ws
mount -t tmpfs -o size=32m,mode=0755 tmpfs gw/ws
mkdir -p gw/ws/src/auth gw/ws/partial
echo unreadable >gw/ws/partial/unreadable
echo readable >gw/ws/partial/readable
chmod 000 gw/ws/partial/unreadable
chmod 755 gw/ws/partial
chmod 644 gw/ws/partial/readable
echo 'pub fn login() {}' > gw/ws/src/auth/login.rs
echo secret > gw/ws/src/private.rs
echo sibling >gw/ws/src/author
echo hidden >gw/ws/src/auth/.hidden
: >gw/ws/src/auth/empty
printf '\000\377 ' >gw/ws/src/auth/binary
dd if=/dev/zero of=gw/ws/src/large bs=1048576 count=16 2>/dev/null
printf '*' | dd of=gw/ws/src/large bs=1 seek=16777215 conv=notrunc 2>/dev/null
# An inactive grant must be refused before consulting even a malformed snapshot.
./capgate keygen --suite hybrid --out-key witness/preflight --out-pub witness/preflight.pub
preflight_grant() {
    # shellcheck disable=SC2086
    ./capgate grant $deployment --root-key witness/root --child-pub witness/preflight.pub \
        --scope src/auth --match prefix --mask 3 --not-before "$1" --exp "$end" --out caller/chain
}
preflight_grant "$((now+300))"
if ./session mount 2>witness/error; then exit 1; fi
grep 'NotYetValid' witness/error
rm caller/chain
preflight_grant "$start"
if ./session mount 2>witness/error; then exit 1; fi
grep 'read-only tmpfs' witness/error
echo too-big >>gw/ws/src/large
mount -o remount,ro gw/ws
if ./session mount 2>witness/error; then exit 1; fi
grep 'invalid snapshot entry' witness/error
mount -o remount,rw gw/ws
truncate -s 16777216 gw/ws/src/large
ln -s login.rs gw/ws/src/auth/link
mount -o remount,ro gw/ws
if ./session mount 2>witness/error; then exit 1; fi
grep 'invalid snapshot entry' witness/error
mount -o remount,rw gw/ws
rm gw/ws/src/auth/link caller/chain witness/preflight witness/preflight.pub
chmod 755 gw/ws/src gw/ws/src/auth
chmod 644 gw/ws/src/auth/* gw/ws/src/auth/.hidden gw/ws/src/private.rs gw/ws/src/large
mount -o remount,ro gw/ws
test -s gw/ws/src/private.rs
test -s gw/ws/src/auth/login.rs
before=$(sha256sum gw/ws/src/private.rs gw/ws/src/auth/login.rs)
provisioned=$(as_gateway "provision $deployment --mode enforced --profile default --epoch 1 --schema 2 --valid-from $start --valid-until $end --root-pub gw/root.pub --gateway-pub gw/signer.pub --state gw/db --workspace-dir gw/ws --out-policy gw/policy --out-trust gw/trust")
printf '1 %s %s %s\n' "${provisioned##*policy_digest=}" "$start" "$end" > witness/windows
for file in gw/policy gw/trust; do
    size=$(wc -c < "$file")
    for shift in 0 8 16 24; do
        printf '%b' "\\0$(printf '%03o' "$(( (size >> shift) & 255 ))")"
    done
    cat "$file"
done >witness/history
su -s /bin/sh daemon -c "umask 077; echo \$\$ > gw/server.pid; exec ./capgate serve $gateway --socket ipc/sock --socket-mode 0660" &
server=$!
tries=0
until test -S ipc/sock; do
    tries=$((tries+1))
    [ "$tries" -lt 100 ] || exit 1
    sleep 0.05
done
umask 022
mkdir -p jail/workspace jail/home jail/tmp jail/bin jail/run/capgate
chmod 000 jail/workspace
chmod 700 jail/home jail/tmp
chown 24001:24001 jail/home jail/tmp
cp busybox jail/bin/busybox
cp session jail/bin/check
chmod 755 jail/bin/busybox jail/bin/check
for app in sh cat find grep ls echo stat mkdir ln rm mv chmod; do ln -s busybox "jail/bin/$app"; done
echo 'outside the protected workspace' > jail/run/capgate/control.txt
umask 077
su -s /bin/sh nobody -c 'test ! -r gw/ws/src/auth/login.rs && test ! -r gw/ws/src/private.rs && test ! -r witness/root && test ! -r gw/db'
session_start() {
    rm -rf jail/home jail/tmp
    mkdir -m700 jail/home jail/tmp
    uid=${4:-24001}
    chown "$uid:$uid" jail/home jail/tmp
    su -s /bin/sh nobody -c 'umask 077; ./capgate keygen --suite hybrid --out-key caller/leaf --out-pub caller/leaf.pub'
    # shellcheck disable=SC2086
    ./capgate grant $deployment --root-key "$root_key" --child-pub caller/leaf.pub --scope "$1" \
      --match "$2" --mask "$3" --not-before "$start" --exp "$end" --out caller/chain
    cp gw/signer.pub caller/gateway.pub
    cp gw/policy caller/policy
    chown nobody caller/chain caller/gateway.pub caller/policy
    if [ "$1" = src/auth ] && [ "${SESSION_BENCHMARK:-0}" = 1 ]; then
        ./session measure native
        su -s /bin/sh nobody -c './session measure gateway' 2>witness/direct.trace
    fi
    started=$(./session clock)
    ./session mount 2>witness/trace &
    adapter=$!
    tries=0
    until grep -F " $PWD/jail/workspace " /proc/self/mountinfo | grep -q ' - fuse capgate '; do
        tries=$((tries+1))
        if ! kill -0 "$adapter" || [ "$tries" -ge 100 ]; then cat witness/trace; exit 1; fi
        sleep 0.05
    done
}
revoke() {
    ./capgate revoke --issuer-key "$root_key" --target-chain caller/chain --index 0 --policy gw/policy --out "witness/revoke-$1"
    pending=$(./session clock)
    ./capgate submit-revoke --socket ipc/sock --gateway-pub gw/signer.pub --issuer-key "$root_key" --revocation "witness/revoke-$1"
    echo "revoke_ack_us=$(($(./session clock)-pending))"
}
retire() {
    umount jail/workspace
    wait "$adapter"
    mv witness/trace "witness/$1.trace"
    rm caller/chain caller/leaf caller/leaf.pub
}
if ./session client -- /bin/ls >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep 'expected session mount' witness/error
# Two chains on one deployment. Each gets a distinct mount, client
# namespace, signing key and home. Only the trusted operator shares the
# frozen source, witness root and authenticated gateway socket.
mkdir -m755 sibling
cp -a jail sibling/jail
mkdir -m700 sibling/witness sibling/caller
chown nobody sibling/caller
for item in session capgate gw ipc; do ln -s "../$item" "sibling/$item"; done
root_key=$PWD/witness/root
session_start src/auth prefix 3
trap 'test ! -f witness/trace || tail -12 witness/trace' EXIT
test "$(./session client -- /bin/cat src/auth/login.rs)" = "pub fn login() {}"
echo "mount_to_first_cat_us=$(($(./session clock)-started))"
# No slot in stdio can smuggle a parent directory into the jailed client.
exec 3<witness
if ./session client -- /bin/echo launched <&3 >witness/leak 2>witness/error; then exit 1; fi
grep 'unsupported standard descriptor 0' witness/error
test ! -s witness/leak
if ./session client -- /bin/sh -c 'exit 0' 1<&3 2>witness/error; then exit 1; fi
grep 'unsupported standard descriptor 1' witness/error
if ./session client -- /bin/echo launched 2<&3 >witness/leak; then exit 1; fi
test ! -s witness/leak
exec 3<&-
if ./session client -- /bin/echo launched <witness/windows >witness/leak 2>witness/error; then exit 1; fi
grep 'unsupported standard descriptor 0' witness/error
test ! -s witness/leak
if [ "${SESSION_BENCHMARK:-0}" = 1 ]; then
    ./session client -- /bin/check measure mount
fi
./session client -- /bin/sh -ec '
    echo marker >/home/probe
    test "$(cat /run/capgate/control.txt)" = "outside the protected workspace"
    test "$(ls)" = src
    test "$(ls src)" = auth
    ls src/auth | grep "^login.rs$"
    test "$(cat src/auth/login.rs)" = "pub fn login() {}"
    if cat src/private.rs >/tmp/out 2>/tmp/err; then exit 1; fi
    test ! -s /tmp/out
    grep "Permission denied" /tmp/err
    if (echo change >src/auth/login.rs) 2>/tmp/err; then exit 1; fi
    grep "Read-only file system" /tmp/err
    if rm src/auth/login.rs; then exit 1; fi
    if mkdir src/auth/new; then exit 1; fi
    if ln src/auth/login.rs src/auth/link; then exit 1; fi
    if chmod 777 src/auth/login.rs; then exit 1; fi
    find . | grep "./src/auth/login.rs"
    grep -r "pub fn login" .
    for private in /proc /dev /gw /caller /ipc /witness "$1/gw/ws/src/auth/login.rs" "$1/gw/ws/src/private.rs"; do test ! -e "$private"; done
' fixture "$PWD"
if [ -n "${BROKER_BIN:-}" ]; then
    test -f broker-trial
    sh -e ./broker-trial
fi
application_rc=0
if [ "$#" -gt 0 ]; then
    echo "Read-only session cwd=/workspace scope=src/auth operations=read,list expires=$end" >&2
    ./session client -- "$@" || application_rc=$?
    echo "Application exit=$application_rc" >&2
fi
primary=$adapter
cd sibling
session_start src/auth/login.rs exact 1 24003
sibling=$adapter
test "$(./session client -- /bin/busybox id -u)" = 24003
# A valid but mismatched scratch identity cannot use this adapter.
chown 24001:24001 jail/home jail/tmp
if ./session client -- /bin/cat src/auth/login.rs >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -i 'permission denied' witness/error
chown 24003:24003 jail/home jail/tmp
test "$(./session client -- /bin/cat src/auth/login.rs)" = "pub fn login() {}"
cd ..
adapter=$primary
test "$(./session client -- /bin/busybox id -u)" = 24001
mkfifo witness/ack
./session client -- /bin/sh -ec '
    /bin/check probe
    if cat src/auth/login.rs >/tmp/out 2>/tmp/err; then exit 1; fi
    test ! -s /tmp/out
    grep "Permission denied" /tmp/err
' <witness/ack >witness/probe &
client=$!
exec 3>witness/ack
tries=0
until grep -q '^probe ready' witness/probe; do
    tries=$((tries+1))
    kill -0 "$client"
    [ "$tries" -lt 200 ] || exit 1
    sleep 0.05
done
revoke prefix
echo 1 >&3
exec 3>&-
wait "$client"
grep '^probe revoked' witness/probe
grep -E 'VmHWM|VmRSS' "/proc/$(awk -v pid="$adapter" '/^NSpid:/{if($NF==pid)print $2}' /proc/[0-9]*/status |tail -1)/status" || true
cd sibling
adapter=$sibling
# The other mount is still present and its held handle was just refused.
./session client -- /bin/sh -ec '
    test ! -e /home/probe
    test "$(ls src/auth)" = login.rs
    test "$(cat src/auth/login.rs)" = "pub fn login() {}"
    if cat src/auth/empty >/tmp/out 2>/tmp/err; then exit 1; fi
    grep "Permission denied" /tmp/err
'
if grep -q ListDirectory witness/trace; then exit 1; fi
echo "Sibling mount still reads under its independent grant after prefix revocation"
revoke exact
kill -KILL "$adapter"
wait "$adapter" || true
if ./session client -- /bin/cat src/auth/login.rs >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -E 'not connected|NotConnected' witness/error
umount jail/workspace
mv witness/trace ../witness/exact.trace
rm caller/chain caller/leaf caller/leaf.pub
cd ..
adapter=$primary
retire prefix
# Fail before sending an action, then after a confirmed execution. In both
# cases the same mount must serve a new independent request at the right seq.
session_start partial prefix 3
# Wait for the adapter to authenticate, then let a second signer process
# win its next sequence. The first request gets Replay without a retry.
test "$(./session client -- /bin/busybox id -u)" = 24001
su -s /bin/sh nobody -c './capgate sign-action --chain caller/chain --leaf-key caller/leaf --policy caller/policy --seq 1 --tool read_file --path partial/readable --out caller/racing'
su -s /bin/sh nobody -c './capgate submit --socket ipc/sock --gateway-pub caller/gateway.pub --leaf-key caller/leaf --submission caller/racing' >witness/racing
grep 'outcome=Some(Succeeded)' witness/racing
rm caller/racing
if ./session client -- /bin/cat partial/readable >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -i 'permission denied' witness/error
grep 'decision=Deny reason=Replay' witness/trace
test "$(./session client -- /bin/cat partial/readable)" = readable
mv ipc/sock ipc/parked
if ./session client -- /bin/cat partial/readable >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -Ei 'not connected|NotConnected' witness/error
mv ipc/parked ipc/sock
test "$(./session client -- /bin/cat partial/readable)" = readable
if ./session client -- /bin/cat partial/unreadable >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -i 'I/O error' witness/error
grep 'outcome=Some(Failed)' witness/trace
test "$(./session client -- /bin/cat partial/readable)" = readable
revoke partial
retire partial
session_start src/large exact 1
./session client -- /bin/check probe-large
revoke large
kill "$(cat gw/server.pid)"
wait "$server" || true
if ./session client -- /bin/cat src/large >witness/leak 2>witness/error; then exit 1; fi
test ! -s witness/leak
grep -Ei 'not connected|NotConnected' witness/error
retire large
if grep -q ' - fuse capgate ' /proc/self/mountinfo; then exit 1; fi
test "$before" = "$(sha256sum gw/ws/src/private.rs gw/ws/src/auth/login.rs)"
as_gateway "checkpoint $gateway --out-anchor gw/head --export-jsonl gw/log --export-sidecar gw/sidecar"
mv gw/head witness/head
# shellcheck disable=SC2086
./capgate verify-receipt $deployment --jsonl gw/log --sidecar gw/sidecar --trusted-history witness/history \
  --effective-intervals witness/windows --anchor witness/head --require-final-anchor >witness/verified
grep -E 'allowed=[1-9][0-9]* denied=[1-9][0-9]* revoked=4 succeeded=[1-9][0-9]* failed=[1-9][0-9]* .*pending=0 .*anchored=true unanchored_suffix=0' witness/verified
echo "jsonl_bytes=$(wc -c <gw/log)"
trap - EXIT
echo 'Session shell and API revocation verified.'
exit "$application_rc"
