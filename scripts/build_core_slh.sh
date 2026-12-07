#!/usr/bin/env bash
# Copy the patched Core tree, add the p2mr_pq_slh_grind_bench test case
# (tools/slh/core/p2mr_pq_slh_grind_bench.patch) and build test_bitcoin. The source tree
# is never modified.
# Usage: scripts/build_core_slh.sh <patched core tree> <liboqs install prefix> <out dir>
#   e.g. scripts/build_core_slh.sh build/core-pq build/oqs-install-strict build/core-pq-slh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${1:?patched core tree}"
OQS="${2:?liboqs install prefix (strict)}"
OUT="${3:?output dir}"
PATCH="$ROOT/tools/slh/core/p2mr_pq_slh_grind_bench.patch"

[ -e "$OUT" ] && { echo "$OUT exists; remove it first" >&2; exit 1; }
rsync -a --exclude 'build-*' "$SRC/" "$OUT/"
echo "patched_tree_diff_sha256 $(git -C "$OUT" diff HEAD | shasum -a 256 | cut -d' ' -f1)"
patch -d "$OUT" -p1 < "$PATCH"
cmake -S "$OUT" -B "$OUT/build-slh" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTS=ON \
  -DLIBOQS_ROOT="$OQS" -DWITH_CCACHE=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF -DWITH_USDT=OFF > "$OUT/cmake.log"
ninja -C "$OUT/build-slh" test_bitcoin > "$OUT/build.log"
shasum -a 256 "$OUT/build-slh/bin/test_bitcoin"
