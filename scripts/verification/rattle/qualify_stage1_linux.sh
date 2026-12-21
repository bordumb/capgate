#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fail-closed Stage 1 qualification runner for Linux x86-64 AVX2 hosts.
# Requires a bootstrapped ../rattle toolchain at the revision pinned in toolchain.lock.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT"

REQUIRE_X86_RUN=0
OUT_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --require-x86-run)
      REQUIRE_X86_RUN=1
      shift
      ;;
    --out-dir)
      OUT_DIR="${2:?missing path for --out-dir}"
      shift 2
      ;;
    *)
      echo "usage: $0 [--require-x86-run] [--out-dir DIR]" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
  echo "error: Stage 1 executable qualification requires Linux x86_64 (got $(uname -s) $(uname -m))" >&2
  exit 1
fi

if ! grep -qw avx2 /proc/cpuinfo; then
  echo "error: Stage 1 Rattle target requires x86-64 AVX2 support" >&2
  exit 1
fi

if [[ "$REQUIRE_X86_RUN" -eq 1 && -z "${X86_RUN_ADAPTER:-}" ]]; then
  echo "error: --require-x86-run requires X86_RUN_ADAPTER=/path/to/x86-run-wrapper" >&2
  exit 1
fi

if ! command -v bazel >/dev/null 2>&1; then
  echo "error: bazel not found on PATH" >&2
  exit 1
fi

EXPECTED_BAZEL="$(python3 -c 'import json; print(json.load(open("toolchain.lock.json"))["bazel"])')"
ACTUAL_BAZEL="$(bazel --version | awk '{print $2}')"
if [[ "$ACTUAL_BAZEL" != "$EXPECTED_BAZEL" ]]; then
  echo "error: expected bazel $EXPECTED_BAZEL from toolchain.lock.json, got $ACTUAL_BAZEL" >&2
  exit 1
fi

# 1. Verify clean locked revisions of ../rattle and ../rattle-kit before any work.
python3 scripts/verification/check_toolchain.py

# 2. Build pinned AnTT and AnTT-core in an isolated scratch directory and verify
#    reference grammar, standalone proofs (including Loops.antt) under both kernels,
#    and all negative mutation controls.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git -C ../rattle archive HEAD antt > "$WORK/antt.tar"
tar -xf "$WORK/antt.tar" -C "$WORK"
PINNED_CHANNEL="$(awk -F'"' '/^channel *=/ {print $2}' "$WORK/antt/rust-toolchain.toml")"
(
  cd "$WORK/antt"
  cargo "+$PINNED_CHANNEL" build --release --locked \
    --target-dir "$WORK/target" -p antt -p antt-core \
    --config profile.release.lto=false \
    --config profile.release.codegen-units=16
)
ANTT_BIN="$WORK/target/release/antt"
ANTT_CORE_BIN="$WORK/target/release/antt-core"

python3 scripts/verification/rattle/check_grammar.py --antt "$ANTT_BIN"
python3 scripts/verification/rattle/check_logic.py --antt "$ANTT_BIN" --both "$ANTT_CORE_BIN"

# 3. Verify that the pinned Rattle std::os::linux::read wrapper exposes descriptor-scoped
#    call_on "read" before attempting the proved executable build.
if ! grep -Fq 'call_on "read" number_1' ../rattle/rattle/library/std/generate-linux.sh; then
  cat >&2 <<'EOF'
error: pinned ../rattle does not yet emit descriptor-scoped `call_on "read" number_1`
for `std::os::linux::read` (`rattle/library/std/generate-linux.sh:450`).
Land the upstream `generate-linux.sh` `read)` limit change, regenerate `linux.rt`,
re-bootstrap `../rattle`, and repin `toolchain.lock.json` before Stage 1 ELF qualification.
EOF
  exit 1
fi

# 4. Build both verified Stage 1 executables (whole-program O3 with fallback disabled,
#    and unoptimized baseline comparison target).
bazel build --define checked=off \
  //core/evaluator:capgate_core \
  //core/evaluator:capgate_core.unopt

O3_ELF="bazel-bin/core/evaluator/capgate_core"
BASE_ELF="bazel-bin/core/evaluator/capgate_core.unopt"
test -x "$O3_ELF"
test -x "$BASE_ELF"

# 5. Run differential parity across Rust reference, baseline Rattle ELF, O3 Rattle ELF,
#    and optional x86-run model adapter.
DIFF_ARGS=(--baseline "$BASE_ELF" --o3 "$O3_ELF")
if [[ -n "${X86_RUN_ADAPTER:-}" ]]; then
  DIFF_ARGS+=(--model-runner "$X86_RUN_ADAPTER")
fi
python3 scripts/verification/rattle/differential.py "${DIFF_ARGS[@]}"

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  sha256sum "$O3_ELF" "$BASE_ELF" > "$OUT_DIR/SHA256SUMS"
  sha512sum "$O3_ELF" "$BASE_ELF" > "$OUT_DIR/SHA512SUMS"
fi

# 6. Re-verify clean locked siblings after the build.
python3 scripts/verification/check_toolchain.py
echo "Stage 1 Linux x86-64 evaluator qualification checks passed."
