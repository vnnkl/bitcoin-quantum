#!/usr/bin/env bash
# Run the prototype's unit and functional tests against the patched Core build and keep
# full logs plus exit statuses, so "tests pass" is a checkable claim.
# Usage: scripts/run_core_tests.sh <core-tree> <build-dir-name> <liboqs-shared-lib> <out-dir> <prototype-dir>
# <prototype-dir> needs bips-ref/ cloned at BIPS_PIN.txt for the official BIP-360 vectors.
set -uo pipefail

CORE="${1:?core tree, e.g. build/core-pq}"
BUILD="${2:?build dir inside the core tree, e.g. build-strict}"
LIBOQS="${3:?path to shared liboqs used by the Python framework}"
OUT="${4:?output dir}"
PROTO="${5:?prototype checkout, e.g. vendor/bitcoin-pq-softfork}"
mkdir -p "$OUT"

UNIT_SUITES="p2mr_pq_tests,versionbits_tests,script_tests,transaction_tests,sighash_tests,script_standard_tests,txvalidationcache_tests"
FUNCTIONAL=(feature_p2mr_pq.py feature_taproot.py feature_block.py feature_segwit.py rpc_blockchain.py mining_basic.py mempool_accept.py feature_versionbits_warning.py)

status_file="$OUT/status.tsv"
printf 'step\texit\tcommand\n' > "$status_file"

run_step() {
  local name="$1"; shift
  "$@" > "$OUT/$name.log" 2>&1
  local code=$?
  printf '%s\t%s\t%s\n' "$name" "$code" "$*" >> "$status_file"
  return 0
}

{
  echo "core_base_commit $(git -C "$CORE" rev-parse HEAD)"
  echo "core_tree_dirty_files $(git -C "$CORE" status --porcelain | wc -l | tr -d ' ')"
  echo "patched_tree_diff_sha256 $(git -C "$CORE" diff HEAD | shasum -a 256 | cut -d' ' -f1)"
  echo "untracked_files_sha256 $(cd "$CORE" && git ls-files --others --exclude-standard -z | sort -z | xargs -0 cat | shasum -a 256 | cut -d' ' -f1)"
  echo "compiler $(c++ --version | head -1)"
  echo "uname $(uname -srm)"
} > "$OUT/environment.txt"

run_step unit "$CORE/$BUILD/bin/test_bitcoin" --run_test="$UNIT_SUITES" --log_level=test_suite
run_step unit_list "$CORE/$BUILD/bin/test_bitcoin" --run_test="$UNIT_SUITES" --list_content
run_step bip360_vectors env PYTHONPATH="$CORE/test/functional" python3 "$PROTO/tools/check_bip360_vectors.py"
run_step functional env PQ_LIBOQS="$LIBOQS" python3 "$CORE/$BUILD/test/functional/test_runner.py" --jobs=6 "${FUNCTIONAL[@]}"

cat "$status_file"
awk -F'\t' 'NR>1 && $2!=0 {bad=1} END {exit bad}' "$status_file"
