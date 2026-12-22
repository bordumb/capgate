#!/bin/sh
# Fuzz every connection parser at the same time for a fixed number of seconds.
# New inputs go to a temporary folder. Failing inputs stay in fuzz/artifacts.
set -eu

seconds="${1:-60}"
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
cd "$(dirname "$0")/../../fuzz"
found=$(mktemp -d)
trap 'rm -rf "$found"' EXIT

cargo "+$toolchain" fmt -- --check
git diff --exit-code -- Cargo.lock
cargo "+$toolchain" fuzz build
git diff --exit-code -- Cargo.lock

running=""
for target in $(cargo "+$toolchain" fuzz list); do
    mkdir "$found/$target"
    cargo "+$toolchain" fuzz run "$target" "$found/$target" "corpus/$target" -- \
        -max_total_time="$seconds" -max_len=20000 -timeout=10 >"$found/$target.log" 2>&1 &
    running="$running $target:$!"
done

failed=0
for entry in $running; do
    target="${entry%%:*}"
    if wait "${entry##*:}"; then
        printf '%s: %s\n' "$target" "$(grep '^Done' "$found/$target.log")"
    else
        failed=1
        printf '%s failed\n' "$target"
        tail -n 60 "$found/$target.log"
    fi
done
exit "$failed"
