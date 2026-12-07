#!/usr/bin/env bash
# Does our bench recipe (standalone libsecp256k1, scale 2) shift fair weights versus the
# author's recipe (libsecp256k1 built inside Core, scale 1)? Runs the four combinations
# interleaved, N rounds, and prints raw bench output tagged by recipe.
# Usage: scripts/matched_recipe.sh <rounds> > results/<host_id>/matched_recipe.txt
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
B="${BUILD_DIR:-$ROOT/build}"
V="${VENDOR_DIR:-$ROOT/vendor}"
ROUNDS="${1:-5}"
CORE_SECP="$B/core-pq/build-strict/src/secp256k1/lib/libsecp256k1.a"
[ -f "$CORE_SECP" ] || { echo "missing $CORE_SECP (build the patched Core tree first)" >&2; exit 1; }

BIN="$B/pq_verify_bench_strict_coresecp"
c++ -O2 -std=c++17 "$V/bitcoin-pq-softfork/tools/pq_verify_bench.cpp" \
  -I "$B/oqs-install-strict/include" -I "$V/bitcoin/src/secp256k1/include" \
  "$B/oqs-install-strict/lib/liboqs.a" "$CORE_SECP" -lpthread -o "$BIN" 2>/dev/null

STANDALONE="$B/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifacts"]["bench-strict"]["path"])' "$B/manifest.json")"
[ -x "$STANDALONE" ] || { echo "missing standalone strict bench at $STANDALONE" >&2; exit 1; }

echo "# core_secp_sha256 $(shasum -a 256 "$CORE_SECP" | cut -d' ' -f1)"
echo "# standalone_bench $STANDALONE"
for r in $(seq 1 "$ROUNDS"); do
  for combo in "core 1" "standalone 2" "standalone 1" "core 2"; do
    set -- $combo
    bin="$BIN"; [ "$1" = standalone ] && bin="$STANDALONE"
    echo "## round=$r secp=$1 scale=$2"
    "$bin" "$2"
  done
done
