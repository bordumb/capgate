#!/bin/sh
# Commands in single quotes expand inside the isolated shell.
# shellcheck disable=SC2016
# Runs the isolated managed revision example. No v1 permissions are accepted.
set -eu
test "$(id -u)" = 0
test "$(uname -s)" = Linux
test -c /dev/fuse
if [ "${1:-}" != private ]; then
    session=${SESSION_BIN:-integrations/sessions/target/release/capgate-session}
    busybox=${BUSYBOX_STATIC:-/bin/busybox.static}
    dir=$(mktemp -d /tmp/cgreview.XXXXXXXX)
    trap 'rm -rf "$dir"' EXIT
    cp "$session" "$dir/session"
    cp "$busybox" "$dir/busybox"
    cp "$0" "$dir/trial"
    cd "$dir"
    chmod 755 . session
    ./session private -- /bin/sh ./trial private
    exit
fi
umask 022
mkdir -p gw/ws jail/workspace jail/bin jail/home jail/tmp jail/run/capgate
mount -t tmpfs -o size=16m,mode=0755 tmpfs gw/ws
mkdir -p gw/ws/src/auth
echo 'pub fn login() {}' >gw/ws/src/auth/login.rs
echo 'obsolete' >gw/ws/src/auth/obsolete.rs
echo 'hidden' >gw/ws/src/private.rs
mount -o remount,ro gw/ws
chmod 000 jail/workspace
chown 24001:24001 jail/tmp jail/home
cp busybox jail/bin/busybox
cp session jail/bin/check
chmod 755 jail/bin/busybox jail/bin/check
for app in sh ls cat sed mv mkdir rm ln grep chmod dd; do ln -s busybox "jail/bin/$app"; done
echo 'outside the protected workspace' >jail/run/capgate/control.txt
umask 077
mkdir operator
mount -t tmpfs -o size=384k,uid=24002,gid=24002,mode=0700 tmpfs operator
review() { ./session review "$@"; }
mount_editor() {
    rm -rf jail/home jail/tmp
    mkdir -m700 jail/home jail/tmp
    chown 24001:24001 jail/home jail/tmp
    ./session edit "$1" &
    adapter=$!
    tries=0
    until grep -q ' - fuse capgate ' /proc/self/mountinfo; do
        tries=$((tries+1))
        kill -0 "$adapter"
        [ "$tries" -lt 100 ] || exit 1
        sleep 0.05
    done
}
unmount_editor() { umount jail/workspace; wait "$adapter"; }
review init
if review start src/auth/login.rs 600 >unexpected 2>scope.log; then
    echo "exact file was accepted as a workspace directory" >&2
    exit 1
fi
test ! -s unexpected
grep -F "Invalid" scope.log
id=$(review start src/auth 600)
other=$(review start src/auth 600)
mount_editor "$id"
./session edit-client -- /bin/sh -ec '
    test ! -e /operator
    test ! -e ../private.rs
    test "$(cat login.rs)" = "pub fn login() {}"
    sed -i "s/login/login_fixed/" login.rs
    echo "test" >login_test.rs
    : >.ignored
    rm obsolete.rs
    mkdir tests
    echo test >tests/check
    grep login_fixed login.rs
    if ln -s login.rs link; then exit 1; fi
    if chmod 777 login.rs; then exit 1; fi
'
test "$(review published 1 src/auth/login.rs)" = "pub fn login() {}"
test "$(review head)" = 1
mkfifo ack
./session edit-client -- /bin/check probe-writer <ack >probe &
writer=$!
exec 3>ack
tries=0
until grep -q '^writer ready' probe; do
    tries=$((tries+1))
    kill -0 "$writer"
    [ "$tries" -lt 100 ] || exit 1
    sleep 0.05
done
started=$(./session clock)
review diff "$id" > frozen
echo "freeze_us=$(($(./session clock)-started)) private_db_bytes=$(wc -c <operator/workspace.sqlite)"
echo 1 >&3
exec 3>&-
wait "$writer"
grep 'frozen handle denied' probe
grep '^D src/auth/obsolete.rs' frozen
grep '^M src/auth/login.rs' frozen
grep '^A src/auth/.ignored' frozen
token=$(sed -n 's/^review=\([^ ]*\) .*/\1/p' frozen)
test -n "$token"
if ./session edit-client -- /bin/sh -c 'echo tamper >login.rs'; then exit 1; fi
unmount_editor
./session test "$id" "$token" -- /bin/busybox sh -ec '
    test "$(cat login.rs)" = "pub fn login_fixed() {}"
    test ! -e obsolete.rs
    test ! -e ../private.rs
    test ! -e /operator
    test -e .ignored
    if echo injected >login.rs; then exit 1; fi
    echo ok >/tmp/local-test
'
rc=0
./session test "$id" "$token" -- /bin/busybox sh -ec 'test ! -e /tmp/local-test; exit 17' || rc=$?
test "$rc" = 17
if ./session test "$id" "$token" -- /bin/busybox sleep 35 2>timeout.log; then
    echo "unexpected successful timeout" >&2
    exit 1
fi
grep -F "test deadline exceeded" timeout.log
review diff "$id" >tested
grep '^operator_test=.* passed exit=0' tested
grep '^operator_test=.* failed exit=17' tested
grep "^review=$token .*agent_reports=unverified" tested
review sign apply "$id" "$token" one >one.sig
review verify apply "$id" "$token" one <one.sig
if review verify discard "$id" "$token" one <one.sig; then exit 1; fi
if review apply "$id" "$token" other <one.sig; then exit 1; fi
if review apply "$id" "$token" one </dev/null; then exit 1; fi
test "$(review head)" = 1
started=$(./session clock)
review apply "$id" "$token" one <one.sig |grep 'head=2'
test "$(review head)" = 2
echo "approval_to_visibility_us=$(($(./session clock)-started))"
review apply "$id" "$token" one <one.sig |grep 'head=2'
test "$(review published 1 src/auth/login.rs)" = "pub fn login() {}"
test "$(review published 2 src/auth/login.rs)" = "pub fn login_fixed() {}"
test "$(review published 2 src/private.rs)" = hidden
test "$(cat gw/ws/src/auth/login.rs)" = "pub fn login() {}"
mount_editor "$other"
./session edit-client -- /bin/sh -ec 'test "$(cat login.rs)" = "pub fn login() {}"; echo stale >login.rs'
unmount_editor
token=$(review diff "$other" | sed -n 's/^review=\([^ ]*\) .*/\1/p')
review sign apply "$other" "$token" stale >stale.sig
if review apply "$other" "$token" stale <stale.sig 2>conflict; then exit 1; fi
grep StaleBase conflict
review sign discard "$other" "$token" discard >discard.sig
review discard "$other" "$token" discard <discard.sig |grep 'head=2'
next=$(review start src/auth 600)
mount_editor "$next"
./session edit-client -- /bin/sh -ec 'test "$(cat login.rs)" = "pub fn login_fixed() {}"; test ! -e obsolete.rs'
review revoke "$next"
if ./session edit-client -- /bin/sh -c 'echo tamper >login.rs'; then exit 1; fi
unmount_editor
review abandon "$next"
# Exercise actual SQLite storage exhaustion below the one-file limit.
full=$(review start src/auth 600)
mount_editor "$full"
./session edit-client -- /bin/sh -ec '
    if dd if=/bin/busybox of=fill bs=4096 count=192 2>/tmp/full; then exit 1; fi
    grep "No space left on device" /tmp/full
'
mount -o remount,size=2m operator
./session edit-client -- /bin/sh -ec 'test "$(cat login.rs)" = "pub fn login_fixed() {}"'
unmount_editor
review abandon "$full"
test "$(review head)" = 2
review status "$id" |grep approved
echo 'Isolated private editing, freeze, apply, replay and discard verified.'
