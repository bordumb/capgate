#!/bin/sh
# Internal fixture for test_linux_view.sh inside the disposable guest.
# The trusted host owns all keys, signing inputs and operation parameters.
# The client can ask for exactly the selected proposal, then its reviewed use.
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
mv "$lab/roles/alice" witness/caller
test -s witness/caller
mkdir -m755 jail/input
{
    printf 'propose draft q91\n'
    cat "$lab/draft.json"
} >witness/proposal
cp witness/proposal jail/input/proposal
chmod 444 jail/input/proposal

# The supervisor supplies a fresh 32-byte challenge on the private pipe.
# A client without the exact response, EOF and successful exit cannot trigger
# either signature. No input from a client-writable directory is accepted.
reject() {
    if ./session handoff witness/proposal -- /bin/sh -ec "$1" 2>witness/refused; then
        echo "unexpected handoff acceptance" >&2
        exit 1
    fi
    grep -Eq 'handoff refused|overlong handoff|handoff timed out' witness/refused
}
reject 'cat'
reject 'cat; echo changed'
reject 'cat; cat /input/proposal; echo extra'
reject 'cat; cat /input/proposal; exit 7'
reject 'cat >/home/previous; cat /home/previous; echo invalid'
reject 'cat /home/previous; cat /input/proposal'
reject 'cat; /bin/busybox sleep 8'
grep -q 'handoff timed out' witness/refused
test ! -e witness/request

# shellcheck disable=SC2016
./session handoff witness/proposal -- /bin/sh -ec '
    test "$(cat src/auth/login.rs)" = "pub fn login() {}"
    test "$(ls -A /input)" = proposal
    test ! -e /input/caller
    test ! -e /witness
    test ! -e "$1/witness/caller"
    test ! -e "$1/witness/service/provider.db"
    test ! -e "$1/witness/service/roles/service"
    test ! -e "$1/witness/reviewer"
    cat
    cat /input/proposal
' trial "$PWD"
./broker client propose "$lab/policy.json" draft witness/caller q91 "$lab/draft.json" Review witness/request
./broker receive "$lab" request witness/request
# Automated reviewer for the synthetic preselected operation only.
./broker client review "$lab/policy.json" witness/request >witness/review
grep -q 'payments-review' witness/review
grep -q 'Compare the callback with the login flow.' witness/review
digest=$(sed -n 's/.*"review_digest": *"\([0-9a-f]*\)".*/\1/p' witness/review)
test -n "$digest"
./broker client decide "$lab/policy.json" witness/request owner witness/reviewer approve "$digest" witness/vote
./broker receive "$lab" decision witness/vote
./broker install "$lab" q91
printf 'use draft q91 publish 1 %s\n' "$digest" >witness/use
cp witness/use jail/input/use
chmod 444 jail/input/use
if ./session handoff witness/use -- /bin/sh -ec 'cat; cat /input/proposal' 2>witness/refused; then
    echo 'proposal cannot be replayed as approved use' >&2
    exit 1
fi
test ! -e witness/action
./session handoff witness/use -- /bin/sh -ec 'test ! -e /input/caller; cat; cat /input/use'
./broker client sign-use "$lab/policy.json" witness/request witness/caller publish 1 witness/action
./broker receive "$lab" action witness/action >witness/initial
grep -q '"status": *"Succeeded"' witness/initial
grep -q 'opened' witness/initial
./broker receive "$lab" action witness/action >witness/repeated
grep -q '"output": *null' witness/repeated
./broker export "$lab" witness/record
./broker audit witness/record/evidence.jsonl "$lab/policy.json" witness/record/anchor.json --require-final-anchor >witness/service-audit
rm -f jail/input/proposal jail/input/use
echo "Keyless client handoff, operator signatures, draft publication and exact retry passed"
