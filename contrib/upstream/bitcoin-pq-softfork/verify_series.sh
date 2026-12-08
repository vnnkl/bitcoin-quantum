#!/usr/bin/env bash
# Apply a patch series to a fresh clone of the prototype at its pinned commit, run the prototype's
# own scripts/build.sh, then its test set, and keep the logs.
#
# Usage: verify_series.sh <run-name> [patch...]
#   MODE=as-is       (default) build.sh exactly as shipped
#   MODE=bypass-apt  a dpkg shim reports every package installed, so an unpatched build.sh gets
#                    past its apt step on macOS and reaches the liboqs and Core build
# Env: JOBS (default 8) caps ninja; SCRATCH (default build/upstream/runs) holds the clones.
# Logs go to contrib/upstream/bitcoin-pq-softfork/evidence/<run-name>/ with paths made repo-relative.
#
# Differences from the prototype's scripts/run_tests.sh: the opt-in PQ_BENCH timing benchmark is
# not run, and tools/tx_weights.py runs when the series adds it.
set -uo pipefail

NAME="${1:?run name}"; shift
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
MAIN="${BQ_MAIN:-$(git -C "$REPO" worktree list --porcelain | sed -n '1s/^worktree //p')}"
VENDOR="${VENDOR_DIR:-$MAIN/vendor}"
SCRATCH="${SCRATCH:-$REPO/build/upstream/runs}"
JOBS="${JOBS:-8}"
MODE="${MODE:-as-is}"
PROTO_COMMIT=486de726b3e60d3f075b860e0c6fe84af09d02df
CORE_COMMIT=f0de87f040621468b956f01f526a43a010310501   # v32.1
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183 # 0.16.0
UNIT_SUITES="p2mr_pq_tests,versionbits_tests,script_tests,transaction_tests,sighash_tests,script_standard_tests,txvalidationcache_tests"
FUNCTIONAL=(feature_p2mr_pq.py feature_taproot.py feature_block.py feature_segwit.py rpc_blockchain.py mining_basic.py mempool_accept.py feature_versionbits_warning.py)

RUN="$SCRATCH/$NAME"
OUT="$HERE/evidence/$NAME"
[ ! -e "$RUN" ] || { echo "$RUN exists; pick a new run name" >&2; exit 64; }
mkdir -p "$RUN" "$OUT" "$RUN/shims"
PATCHES=()
for p in "$@"; do PATCHES+=("$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"); done

status="$OUT/status.tsv"
printf 'step\texit\tcommand\n' > "$status"
step() { # name cmd...
  local name="$1"; shift
  "$@" > "$OUT/$name.log" 2>&1
  local code=$?
  printf '%s\t%s\t%s\n' "$name" "$code" "$*" >> "$status"
  return "$code"
}

# ninja is capped at $JOBS (shared machine). build.sh calls ninja directly, so a PATH shim does it.
printf '#!/bin/sh\nexec %s -j%s "$@"\n' "$(command -v ninja)" "$JOBS" > "$RUN/shims/ninja"
# Without a tty sudo cannot prompt; the shim runs the command unprivileged and says so.
printf '#!/bin/sh\necho "[sudo shim] $*" >&2\nexec "$@"\n' > "$RUN/shims/sudo"
if [ "$MODE" = bypass-apt ]; then
  printf '#!/bin/sh\necho "[dpkg shim] $*: reported installed" >&2\nexit 0\n' > "$RUN/shims/dpkg"
fi
chmod +x "$RUN/shims"/*

P="$RUN/bitcoin-pq-softfork"
git clone -q --no-local "$VENDOR/bitcoin-pq-softfork" "$P"
git -C "$P" checkout -q -b verify "$PROTO_COMMIT"
if [ ${#PATCHES[@]} -gt 0 ]; then
  step apply_series git -C "$P" am "${PATCHES[@]}" || { cat "$status"; exit 1; }
fi
# Seed the clones build.sh would otherwise fetch from GitHub, at the same commits.
git clone -q --no-local "$VENDOR/bitcoin" "$P/bitcoin" && git -C "$P/bitcoin" checkout -q "$CORE_COMMIT"
git clone -q --no-local "$VENDOR/liboqs" "$P/liboqs" && git -C "$P/liboqs" checkout -q "$LIBOQS_COMMIT"

{
  echo "mode $MODE"
  echo "jobs $JOBS"
  echo "prototype_base $PROTO_COMMIT"
  echo "series:"; git -C "$P" log --format='  %h %s' "$PROTO_COMMIT..HEAD"
  echo "patches_sha256:"; for p in "${PATCHES[@]}"; do echo "  $(shasum -a 256 "$p" | cut -d' ' -f1) $(basename "$p")"; done
  echo "core_base $(git -C "$P/bitcoin" rev-parse HEAD)"
  echo "liboqs $(git -C "$P/liboqs" rev-parse HEAD)"
  echo "compiler $(c++ --version 2>&1 | head -1)"
  echo "cmake $(cmake --version | head -1)"
  echo "uname $(uname -srm)"
} > "$OUT/environment.txt"

export PATH="$RUN/shims:$PATH"
unset PQ_LIBOQS
step build bash "$P/scripts/build.sh"
built=$?
# What the consensus liboqs build enabled: CPU-specific variants and instruction switches.
hdr="$P/oqs-install-portable/include/oqs/oqsconfig.h"
[ ! -f "$hdr" ] || grep -E '^#define OQS_(ENABLE_SIG_[a-z0-9_]+_(aarch64|avx2|x86_64)|USE_[A-Z0-9_]+_INSTRUCTIONS|DIST_BUILD)' "$hdr" \
  > "$OUT/oqsconfig_cpu_defines.txt"
if [ "$built" -eq 0 ]; then
  B="$P/bitcoin/build-pq"
  step unit "$B/bin/test_bitcoin" --run_test="$UNIT_SUITES" --log_level=test_suite
  step functional python3 "$B/test/functional/test_runner.py" --jobs=4 "${FUNCTIONAL[@]}"
  step bip360_vectors python3 "$P/tools/check_bip360_vectors.py"
  if [ -f "$P/tools/tx_weights.py" ]; then
    step tx_weights python3 "$P/tools/tx_weights.py" --configfile="$B/test/config.ini"
    cp "$P/test-vectors/tx_weights.json" "$P/test-vectors/tx_weights_output.txt" "$OUT/" 2>/dev/null
  fi
fi

# Repo-relative paths: the scratch clone becomes <run>, anything else under $HOME becomes ~.
for f in "$OUT"/*; do
  sed -i.bak -e "s|$RUN|<run>|g" -e "s|$REPO/|./|g" -e "s|$MAIN/|./|g" -e "s|$HOME|~|g" "$f" && rm -f "$f.bak"
done
cat "$status"
awk -F'\t' 'NR>1 && $2!=0 {bad=1} END {exit bad}' "$status"
