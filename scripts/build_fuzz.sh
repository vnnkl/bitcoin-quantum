#!/usr/bin/env bash
# Idempotent: build the patched Core fuzz binary with ASan + UBSan + libFuzzer, linked against a
# strict liboqs that is itself built with ASan + UBSan + libFuzzer coverage. Writes
# $FUZZ_DIR/manifest.json (sources, compiler, flags, artifact sha256).
#
# Sources are read from $VENDOR_DIR and never modified. The patched tree is a copy at
# $FUZZ_DIR/core: Core v32.1 + prototype patches 0001-0005 + tools/fuzz/core/*.patch.
#
#   VENDOR_DIR=/path/to/vendor scripts/build_fuzz.sh
#   $FUZZ_DIR/core/build-fuzz/bin/fuzz      (FUZZ=<target> <binary> <corpus dir>)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Pins, OQS_COMMON / OQS_STRICT and check_strict_header come from build_deps.sh (main is not run).
# shellcheck source=build_deps.sh
source "$ROOT/scripts/build_deps.sh"
FUZZ_DIR="${FUZZ_DIR:-$BUILD_DIR/fuzz}"
MANIFEST="$FUZZ_DIR/manifest.json"
LLVM_PREFIX="${LLVM_PREFIX:-/opt/homebrew/opt/llvm}"
JOBS="${JOBS:-8}"
CC_FUZZ="$LLVM_PREFIX/bin/clang"
CXX_FUZZ="$LLVM_PREFIX/bin/clang++"
OQS_SAN_CFLAGS="-fsanitize=address,undefined,fuzzer-no-link -fno-omit-frame-pointer -g"
CORE_SANITIZERS="address,fuzzer,undefined"
CORE_EXTRA_FLAGS="-ftrivial-auto-var-init=pattern"   # as Core's libfuzzer preset
HARNESS_PATCHES=("$ROOT"/tools/fuzz/core/*.patch)

log() { printf '[build_fuzz] %s\n' "$*"; }
die() { printf '[build_fuzz] ERROR: %s\n' "$*" >&2; exit 1; }

check_pinned() { # name commit
  local dir="$VENDOR_DIR/$1" head
  head="$(git -C "$dir" rev-parse HEAD)" || die "$dir is not a git checkout; run scripts/build_deps.sh first"
  [ "$head" = "$2" ] || die "$dir is at $head, expected $2"
  require_clean "$dir"
}

build_oqs_asan() {
  local bld="$FUZZ_DIR/oqs-asan" inst="$FUZZ_DIR/oqs-install-asan" art="oqs-install-asan/lib/liboqs.a" f
  local flags=("${OQS_COMMON[@]}" "${OQS_STRICT[@]}" "-DCMAKE_C_COMPILER=$CC_FUZZ" "-DCMAKE_C_FLAGS=$OQS_SAN_CFLAGS")
  local inputs=("commit=$LIBOQS_COMMIT" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${flags[@]}"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" oqs-asan "$art" "${inputs[@]}"; then
    log "building sanitized strict liboqs"
    rm -rf "$bld" "$inst"
    cmake -S "$VENDOR_DIR/liboqs" -B "$bld" "${flags[@]}" -DCMAKE_INSTALL_PREFIX="$inst" >"$FUZZ_DIR/oqs-asan-cmake.log" 2>&1 \
      || die "liboqs configure failed, see $FUZZ_DIR/oqs-asan-cmake.log"
    cmake --build "$bld" -j "$JOBS" >"$FUZZ_DIR/oqs-asan-build.log" 2>&1 \
      || die "liboqs build failed, see $FUZZ_DIR/oqs-asan-build.log"
    cmake --install "$bld" >>"$FUZZ_DIR/oqs-asan-build.log" 2>&1 || die "liboqs install failed"
  fi
  check_strict_header "$inst/include/oqs/oqsconfig.h"
  manifest record "$MANIFEST" oqs-asan "$art" "${inputs[@]}"
}

# The tree is made once per input set. A tree made from other inputs is never patched over:
# the script stops and asks for it to be removed.
prepare_core_tree() {
  local tree="$FUZZ_DIR/core" stamp="$FUZZ_DIR/core.inputs" want p
  want="$(printf 'bitcoin=%s\nprototype=%s\n' "$BITCOIN_COMMIT" "$PROTO_COMMIT"
    for p in "$VENDOR_DIR"/bitcoin-pq-softfork/patches/*.patch "${HARNESS_PATCHES[@]}"; do
      printf '%s=%s\n' "$(basename "$p")" "$(manifest sha256 "$p")"
    done)"
  if [ -e "$tree" ]; then
    [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$want" ] \
      || die "$tree was made from other inputs (see $stamp); remove $tree and $stamp, then rerun"
    log "patched tree present"
    return
  fi
  log "copying Core and applying patches"
  rsync -a "$VENDOR_DIR/bitcoin/" "$tree/"
  for p in "$VENDOR_DIR"/bitcoin-pq-softfork/patches/*.patch; do
    git -C "$tree" apply "$p" || die "prototype patch $(basename "$p") failed"
  done
  printf '%s\n' "$(git -C "$tree" diff HEAD | shasum -a 256 | cut -d' ' -f1)" > "$FUZZ_DIR/prototype_tree_diff.sha256"
  for p in "${HARNESS_PATCHES[@]}"; do
    patch -s -d "$tree" -p1 < "$p" || die "harness patch $(basename "$p") failed"
  done
  printf '%s\n' "$want" > "$stamp"
}

build_core_fuzz() {
  local tree="$FUZZ_DIR/core" bld="$FUZZ_DIR/core/build-fuzz" art="core/build-fuzz/bin/fuzz"
  local flags=(-GNinja -DBUILD_FOR_FUZZING=ON "-DSANITIZERS=$CORE_SANITIZERS"
    "-DCMAKE_C_COMPILER=$CC_FUZZ" "-DCMAKE_CXX_COMPILER=$CXX_FUZZ"
    "-DCMAKE_C_FLAGS=$CORE_EXTRA_FLAGS" "-DCMAKE_CXX_FLAGS=$CORE_EXTRA_FLAGS"
    "-DLIBOQS_ROOT=$FUZZ_DIR/oqs-install-asan"
    -DENABLE_WALLET=OFF -DENABLE_IPC=OFF -DWITH_ZMQ=OFF -DWITH_USDT=OFF -DWITH_CCACHE=OFF)
  local inputs=("tree=$(cat "$FUZZ_DIR/core.inputs" | shasum -a 256 | cut -d' ' -f1)" "compiler=$COMPILER"
    "liboqs_a=$(manifest sha256 "$FUZZ_DIR/oqs-install-asan/lib/liboqs.a")") f
  for f in "${flags[@]}"; do inputs+=("flag=${f//$ROOT\//}"); done  # repo-relative in the manifest
  if ! manifest fresh "$MANIFEST" core-fuzz "$art" "${inputs[@]}"; then
    log "configuring and building the fuzz binary (-j$JOBS)"
    cmake -S "$tree" -B "$bld" "${flags[@]}" >"$FUZZ_DIR/core-fuzz-cmake.log" 2>&1 \
      || die "Core configure failed, see $FUZZ_DIR/core-fuzz-cmake.log"
    cmake --build "$bld" --target fuzz -j "$JOBS" >"$FUZZ_DIR/core-fuzz-build.log" 2>&1 \
      || die "Core fuzz build failed, see $FUZZ_DIR/core-fuzz-build.log"
  fi
  manifest record "$MANIFEST" core-fuzz "$art" "${inputs[@]}"
}

main() {
  mkdir -p "$FUZZ_DIR"
  [ -x "$CXX_FUZZ" ] || die "no $CXX_FUZZ; set LLVM_PREFIX to an LLVM with libFuzzer"
  COMPILER="$("$CXX_FUZZ" --version 2>&1 | sed -n 1p)"
  CMAKE_VERSION="$(cmake --version 2>&1 | sed -n 1p)"
  manifest set "$MANIFEST" compiler "$COMPILER"
  check_pinned liboqs "$LIBOQS_COMMIT"
  check_pinned bitcoin "$BITCOIN_COMMIT"
  check_pinned bitcoin-pq-softfork "$PROTO_COMMIT"
  manifest source "$MANIFEST" liboqs "$LIBOQS_URL" "$LIBOQS_COMMIT"
  manifest source "$MANIFEST" bitcoin "$BITCOIN_URL" "$BITCOIN_COMMIT"
  manifest source "$MANIFEST" bitcoin-pq-softfork "$PROTO_URL" "$PROTO_COMMIT"
  build_oqs_asan
  prepare_core_tree
  build_core_fuzz
  log "prototype tree diff sha256 $(cat "$FUZZ_DIR/prototype_tree_diff.sha256")"
  log "done: $FUZZ_DIR/core/build-fuzz/bin/fuzz; manifest at $MANIFEST"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main; fi
