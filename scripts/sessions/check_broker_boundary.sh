#!/bin/sh
# Internal fixture for test_linux_view.sh inside the disposable guest.
# Only the fixed synthetic client runs inside the mount. All review,
# installation, provider access and reconciliation stay with the operator.
set -eu
umask 077
test "$(id -u)" = 0
test -f witness/history
test -f jail/run/capgate/control.txt
lab=witness/service
./broker init "$lab"
test -s "$lab/provider.db"
test -s "$lab/roles/service"
mv "$lab/roles/owner" witness/reviewer
mkdir -m755 jail/input
cp broker jail/bin/broker
chmod 755 jail/bin/broker
cp "$lab/draft.json" jail/input/draft
cp "$lab/policy.json" jail/input/policy
chmod 444 jail/input/draft jail/input/policy
mv "$lab/roles/alice" jail/input/caller
chown 24001:24001 jail/input/caller
# shellcheck disable=SC2016
./session client -- /bin/sh -ec '
    test "$(cat src/auth/login.rs)" = "pub fn login() {}"
    test -r /input/caller
    test ! -e /witness
    test ! -e "$1/witness/service/provider.db"
    test ! -e "$1/witness/service/roles/service"
    test ! -e "$1/witness/reviewer"
    /bin/broker client propose /input/policy draft /input/caller q91 /input/draft Review /home/request
' trial "$PWD"
./broker receive "$lab" request jail/home/request
# Automated reviewer for the synthetic preselected operation only.
./broker client review "$lab/policy.json" jail/home/request >witness/review
grep -q 'payments-review' witness/review
grep -q 'Compare the callback with the login flow.' witness/review
digest=$(sed -n 's/.*"review_digest": *"\([0-9a-f]*\)".*/\1/p' witness/review)
test -n "$digest"
./broker client decide "$lab/policy.json" jail/home/request owner witness/reviewer approve "$digest" witness/vote
./broker receive "$lab" decision witness/vote
./broker install "$lab" q91
./session client -- /bin/broker client sign-use /input/policy /home/request /input/caller publish 1 /home/action
./broker receive "$lab" action jail/home/action >witness/initial
grep -q '"status": *"Succeeded"' witness/initial
grep -q 'opened' witness/initial
./broker receive "$lab" action jail/home/action >witness/repeated
grep -q '"output": *null' witness/repeated
./broker export "$lab" witness/record
./broker audit witness/record/evidence.jsonl "$lab/policy.json" witness/record/anchor.json --require-final-anchor >witness/service-audit
rm -f jail/input/caller jail/input/draft jail/input/policy jail/bin/broker
echo "Isolated signed draft request, operator approval, publication and exact retry passed"
