#!/bin/sh
# Mandatory broker gate. The general filesystem fixture also runs standalone.
set -eu
: "${BROKER_BIN:?set BROKER_BIN to the static capgate-broker-lab binary}"
test -x "$BROKER_BIN"
test "$#" -eq 0
exec sh "$(dirname "$0")/test_linux_view.sh"
