#!/usr/bin/env bash
# Build the SLH-DSA grinding tools.
#   slhx      liboqs's slh_dsa_c sources with -DSLH_EXPERIMENTAL (compression counter on),
#             same optimisation flags liboqs uses. Counts work; never used for timing.
#   slh_time  links the strict liboqs.a and libsecp256k1.a that scripts/build_deps.sh built.
#   slh_pool  links the strict liboqs.a: one repeated signature against different ones in turn.
# Env: VENDOR_DIR (default ./vendor), DEPS_DIR (default ./build, holds oqs-install-strict
# and secp), OUT_DIR (default ./build/slh). Prints the sha256 of each binary.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
V="${VENDOR_DIR:-$ROOT/vendor}"
D="${DEPS_DIR:-$ROOT/build}"
OUT="${OUT_DIR:-$ROOT/build/slh}"
SLH="$V/liboqs/src/sig/slh_dsa/slh_dsa_c"
OQS="$D/oqs-install-strict"
SECP="$D/secp"
for p in "$SLH/slh_dsa.c" "$OQS/lib/liboqs.a" "$SECP/lib/libsecp256k1.a"; do
  [ -f "$p" ] || { echo "missing $p" >&2; exit 1; }
done
mkdir -p "$OUT"

ARCH_FLAGS=()
[ "$(uname -m)" = arm64 ] && ARCH_FLAGS=(-march=armv8-a+crypto)

cc -O3 -DNDEBUG -std=gnu11 "${ARCH_FLAGS[@]}" -fomit-frame-pointer -DSLH_EXPERIMENTAL \
  -I"$SLH" -I"$OQS/include" "$ROOT/tools/slh/slhx.c" \
  "$SLH/sha2_256.c" "$SLH/sha2_512.c" "$SLH/sha3_api.c" "$SLH/sha3_f1600.c" \
  "$SLH/slh_sha2.c" "$SLH/slh_shake.c" "$SLH/slh_prehash.c" -o "$OUT/slhx"

cc -O2 -std=gnu11 -I"$OQS/include" -I"$SECP/include" "$ROOT/tools/slh/slh_time.c" \
  "$OQS/lib/liboqs.a" "$SECP/lib/libsecp256k1.a" -lpthread -o "$OUT/slh_time"

cc -O2 -std=gnu11 -Wall -Wextra -I"$OQS/include" "$ROOT/tools/slh/slh_pool.c" \
  "$OQS/lib/liboqs.a" -lpthread -o "$OUT/slh_pool"

echo "# compiler $(cc --version | head -1)"
shasum -a 256 "$OQS/lib/liboqs.a" "$SECP/lib/libsecp256k1.a" "$OUT/slhx" "$OUT/slh_time" "$OUT/slh_pool"
