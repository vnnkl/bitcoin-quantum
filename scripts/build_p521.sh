#!/usr/bin/env bash
# Idempotent: clone pinned P-521 implementations, build them, build libsecp256k1 the way Bitcoin Core
# does, link one tools/p521 bench binary per implementation, and write $P521_DIR/manifest.json.
#
#   openssl          OpenSSL, default ./Configure (generic Montgomery code for P-521)
#   openssl-nistp    OpenSSL with enable-ec_nistp_64_gcc_128 (64-bit P-521 field code)
#   awslc            AWS-LC (s2n-bignum P-521 assembly on arm64 and x86_64)
#   boringssl        BoringSSL
#   fast             tools/p521/fast, a variable-time Schnorr-core verifier: 64-bit C, plus a NEON
#                    squaring path on arm64
#   fast-portable    the same built with -DP521_FAST_PORTABLE: 64-bit C only
#   fast-x86         tools/p521/fast with saturated 9x64 x86-64 BMI2+ADX asm kernels (x86_64 only)
#   secp384k1        callebtc/secp384k1 (384-bit GLV curve, libsecp256k1 port), tools/secp384k1 bench
#
# Each libcrypto variant also gets a P-384 bench (the same source with -DBENCH_CURVE=384), recorded as
# bench-p384-<variant>.
#
# Env: P521_DIR (default ./build/p521; sources in $P521_DIR/src), VENDOR_DIR (holds bitcoin/ at Core
# v32.1; default ./vendor, else the main checkout's vendor/ when this is a git worktree, read-only),
# JOBS (default 8), P521_IMPLS (default "openssl openssl-nistp awslc boringssl fast fast-portable
# fast-x86 secp384k1"; fast-x86 is skipped cleanly on non-x86_64 hosts).
# An artifact is reused only if the manifest records the same inputs and its hash still matches.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
P521_DIR="${P521_DIR:-$ROOT/build/p521}"
SRC_DIR="$P521_DIR/src"
MANIFEST="$P521_DIR/manifest.json"
MANIFEST_PY="$ROOT/scripts/manifest.py"
BENCH_SRC="$ROOT/tools/p521/p521_bench.c"
JOBS="${JOBS:-8}"
P521_IMPLS="${P521_IMPLS-openssl openssl-nistp awslc boringssl fast fast-portable fast-x86 secp384k1}" # set but empty: libsecp256k1 only

OPENSSL_URL=https://github.com/openssl/openssl.git
OPENSSL_COMMIT=c8bd5a57108599ac650bbae77fcabe3109dab2e8   # tag openssl-3.6.5
AWSLC_URL=https://github.com/aws/aws-lc.git
AWSLC_COMMIT=44766fa7daa88e5afc7fc6de3311c48eeeb02f39     # tag v1.73.0
BORINGSSL_URL=https://github.com/google/boringssl.git
BORINGSSL_COMMIT=9c0e2c3d9b4a4ba34906f49a611514e32a2a422b # main, 2026-12-08
BITCOIN_COMMIT=f0de87f040621468b956f01f526a43a010310501   # v32.1, libsecp256k1 subtree
SECP384K1_URL=https://github.com/callebtc/secp384k1.git
SECP384K1_COMMIT=5ec157929d09afa74906572a656eaaa05d9553a0 # main, 2026-12-06

log() { printf '[build_p521] %s\n' "$*"; }
die() { printf '[build_p521] ERROR: %s\n' "$*" >&2; exit 1; }
manifest() { python3 "$MANIFEST_PY" "$@"; }

require_clean() { # dir
  local dirty
  dirty="$(git -C "$1" status --porcelain)" || die "cannot read git status of $1"
  [ -z "$dirty" ] || die "$1 has local changes, refusing to build from it:
$dirty"
}

# Clone into a staging dir and rename into place only after the commit is verified.
fetch_pinned() { # name url commit
  local dir="$SRC_DIR/$1" stage="$SRC_DIR/.staging-$1"
  if [ -e "$dir" ]; then
    local head
    head="$(git -C "$dir" rev-parse HEAD)" || die "$dir exists but is not a usable git checkout; remove it and rerun"
    [ "$head" = "$3" ] || die "$dir is at $head, expected $3"
    log "$1 present at $3"
  else
    log "cloning $1 at $3"
    mkdir -p "$SRC_DIR"
    rm -rf "$stage"
    mkdir "$stage"
    git -C "$stage" init -q
    git -C "$stage" remote add origin "$2"
    git -C "$stage" fetch -q --depth 1 origin "$3" || die "fetch of $1 $3 failed"
    git -C "$stage" checkout -q FETCH_HEAD
    [ "$(git -C "$stage" rev-parse HEAD)" = "$3" ] || die "$1 checkout mismatch"
    mv "$stage" "$dir"
  fi
  require_clean "$dir"
  manifest source "$MANIFEST" "$1" "$2" "$3"
}

# The pinned Core tree: VENDOR_DIR if set, else ./vendor, else the main checkout's vendor/ (worktrees).
# Only read: libsecp256k1 is configured out of tree.
find_bitcoin() {
  local cand main
  if [ -n "${VENDOR_DIR:-}" ]; then
    cand="$VENDOR_DIR/bitcoin"
  elif [ -d "$ROOT/vendor/bitcoin" ]; then
    cand="$ROOT/vendor/bitcoin"
  else
    main="$(git -C "$ROOT" worktree list --porcelain | sed -n '1s/^worktree //p')"
    cand="$main/vendor/bitcoin"
  fi
  [ -d "$cand/src/secp256k1" ] || die "no Core tree at $cand; run scripts/build_deps.sh or set VENDOR_DIR"
  [ "$(git -C "$cand" rev-parse HEAD)" = "$BITCOIN_COMMIT" ] || die "$cand is not at $BITCOIN_COMMIT"
  require_clean "$cand"
  printf '%s' "$cand"
}

COMPILER=""
CMAKE_VERSION=""

# Same option set as scripts/build_deps.sh build_secp (mirrors Core's cmake/secp256k1.cmake).
SECP_FLAGS=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
  -DCMAKE_C_VISIBILITY_PRESET=hidden -DSECP256K1_ENABLE_API_VISIBILITY_ATTRIBUTES=OFF
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_LIBDIR=lib
  -DSECP256K1_ENABLE_MODULE_ECDH=OFF -DSECP256K1_ENABLE_MODULE_RECOVERY=ON
  -DSECP256K1_ENABLE_MODULE_MUSIG=ON -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON
  -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON
  -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF
  -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_EXAMPLES=OFF)

build_secp() { # bitcoin_dir
  local src="$1/src/secp256k1" bld="$P521_DIR/secp-build" inst="$P521_DIR/secp"
  local art="secp/lib/libsecp256k1.a" f
  local inputs=("commit=$BITCOIN_COMMIT" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${SECP_FLAGS[@]}"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" secp "$art" "${inputs[@]}"; then
    log "building secp256k1"
    rm -rf "$bld" "$inst"
    cmake -S "$src" -B "$bld" "${SECP_FLAGS[@]}" -DCMAKE_INSTALL_PREFIX="$inst" >"$P521_DIR/secp-cmake.log" 2>&1 \
      || die "secp256k1 configure failed, see $P521_DIR/secp-cmake.log"
    cmake --build "$bld" -j "$JOBS" >"$P521_DIR/secp-build.log" 2>&1 \
      || die "secp256k1 build failed, see $P521_DIR/secp-build.log"
    cmake --install "$bld" >>"$P521_DIR/secp-build.log" 2>&1 || die "secp256k1 install failed"
  fi
  manifest source "$MANIFEST" bitcoin https://github.com/bitcoin/bitcoin.git "$BITCOIN_COMMIT"
  manifest secp-flags "$MANIFEST" "$bld/CMakeCache.txt"
  manifest record "$MANIFEST" secp "$art" "${inputs[@]}"
}

# Default config apart from linking statically and skipping tests, docs and the CLI; none of those
# touch the EC code. The nistp variant adds only enable-ec_nistp_64_gcc_128.
OPENSSL_COMMON=(no-shared no-tests no-docs no-apps)

build_openssl() { # variant extra-config...
  local variant="$1"; shift
  local bld="$P521_DIR/$variant-build" art="$variant/lib/libcrypto.a" f
  local config=("${OPENSSL_COMMON[@]}" "$@")
  local inputs=("commit=$OPENSSL_COMMIT" "compiler=$COMPILER")
  for f in "${config[@]}"; do inputs+=("config=$f"); done
  if ! manifest fresh "$MANIFEST" "lib-$variant" "$art" "${inputs[@]}"; then
    log "building $variant"
    rm -rf "$bld" "$P521_DIR/$variant"
    mkdir -p "$bld" "$P521_DIR/$variant/lib"
    (cd "$bld" && perl "$SRC_DIR/openssl/Configure" "${config[@]}" --prefix="$P521_DIR/$variant") \
      >"$P521_DIR/$variant-configure.log" 2>&1 || die "$variant configure failed, see $P521_DIR/$variant-configure.log"
    make -C "$bld" -j "$JOBS" build_libs >"$P521_DIR/$variant-build.log" 2>&1 \
      || die "$variant build failed, see $P521_DIR/$variant-build.log"
    cp "$bld/libcrypto.a" "$P521_DIR/$variant/lib/libcrypto.a"
    rm -rf "$P521_DIR/$variant/include"
    mkdir -p "$P521_DIR/$variant/include"
    # Generated headers (configuration.h, opensslv.h) live in the build tree, the rest in the source.
    cp -R "$SRC_DIR/openssl/include/openssl" "$P521_DIR/$variant/include/"
    cp "$bld"/include/openssl/*.h "$P521_DIR/$variant/include/openssl/"
  fi
  manifest record "$MANIFEST" "lib-$variant" "$art" "${inputs[@]}"
}

build_cmake_crypto() { # variant src flags...
  local variant="$1" src="$2"; shift 2
  local bld="$P521_DIR/$variant-build" art="$variant/lib/libcrypto.a" f
  local flags=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF "$@")
  local commit
  commit="$(git -C "$src" rev-parse HEAD)"
  local inputs=("commit=$commit" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${flags[@]}"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" "lib-$variant" "$art" "${inputs[@]}"; then
    log "building $variant"
    rm -rf "$bld" "$P521_DIR/$variant"
    cmake -S "$src" -B "$bld" "${flags[@]}" >"$P521_DIR/$variant-cmake.log" 2>&1 \
      || die "$variant configure failed, see $P521_DIR/$variant-cmake.log"
    cmake --build "$bld" -j "$JOBS" --target crypto >"$P521_DIR/$variant-build.log" 2>&1 \
      || die "$variant build failed, see $P521_DIR/$variant-build.log"
    mkdir -p "$P521_DIR/$variant/lib"
    local lib
    lib="$(find "$bld" -name libcrypto.a | head -1)"
    [ -n "$lib" ] || die "$variant: no libcrypto.a under $bld"
    cp "$lib" "$P521_DIR/$variant/lib/libcrypto.a"
    cp -R "$src/include" "$P521_DIR/$variant/include"
  fi
  manifest record "$MANIFEST" "lib-$variant" "$art" "${inputs[@]}"
}

BENCH_CFLAGS="-O2 -std=c11"

build_bench() { # variant
  build_curve_bench "$1" 521 "bench-$1" "bin/p521_bench_$1"
  build_curve_bench "$1" 384 "bench-p384-$1" "bin/p384_bench_$1"
}

build_curve_bench() { # variant curve-bits manifest-key artifact
  local variant="$1" bits="$2" key="$3" art="$4" inst="$P521_DIR/$1"
  local out="$P521_DIR/$art"
  local inputs=("bench_c=$(manifest sha256 "$BENCH_SRC")" "compiler=$COMPILER" "cflags=$BENCH_CFLAGS"
    "libcrypto_a=$(manifest sha256 "$inst/lib/libcrypto.a")"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  [ "$bits" = 521 ] || inputs+=("curve=$bits")
  if ! manifest fresh "$MANIFEST" "$key" "$art" "${inputs[@]}"; then
    log "building bench ($variant, P-$bits)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.o"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -DBENCH_CURVE="$bits" -DP521_IMPL="\"$variant\"" -I "$inst/include" \
      -I "$P521_DIR/secp/include" -c "$BENCH_SRC" -o "$out.o" || die "bench ($variant, P-$bits) compile failed"
    # BoringSSL's libcrypto is C++, so link with the C++ driver for every variant.
    c++ "$out.o" "$inst/lib/libcrypto.a" "$P521_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" \
      || die "bench ($variant, P-$bits) link failed"
    rm -f "$out.o"
  fi
  manifest record "$MANIFEST" "$key" "$art" "${inputs[@]}"
}

# callebtc/secp384k1 the way build_secp builds libsecp256k1: static, Release, only the modules used.
build_secp384k1() {
  local src="$SRC_DIR/secp384k1" bld="$P521_DIR/secp384k1-build" inst="$P521_DIR/secp384k1"
  local art="secp384k1/lib/libsecp384k1.a" f
  local flags=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    -DSECP384K1_ENABLE_MODULE_EXTRAKEYS=ON -DSECP384K1_ENABLE_MODULE_SCHNORRSIG=ON
    -DSECP384K1_ENABLE_MODULE_ECDH=OFF -DSECP384K1_ENABLE_MODULE_MUSIG=OFF
    -DSECP384K1_ENABLE_MODULE_ELLSWIFT=OFF -DSECP384K1_ENABLE_MODULE_SILENTPAYMENTS=OFF
    -DSECP384K1_BUILD_BENCHMARK=OFF -DSECP384K1_BUILD_TESTS=OFF -DSECP384K1_BUILD_EXHAUSTIVE_TESTS=OFF
    -DSECP384K1_BUILD_CTIME_TESTS=OFF -DSECP384K1_INSTALL=ON -DCMAKE_INSTALL_LIBDIR=lib)
  local inputs=("commit=$SECP384K1_COMMIT" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${flags[@]}"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" lib-secp384k1 "$art" "${inputs[@]}"; then
    log "building secp384k1"
    rm -rf "$bld" "$inst"
    # The install prefix is an absolute path: pass it here, keep it out of the manifest inputs.
    cmake -S "$src" -B "$bld" "${flags[@]}" -DCMAKE_INSTALL_PREFIX="$inst" >"$P521_DIR/secp384k1-cmake.log" 2>&1 \
      || die "secp384k1 configure failed, see $P521_DIR/secp384k1-cmake.log"
    { cmake --build "$bld" -j "$JOBS" && cmake --install "$bld"; } >"$P521_DIR/secp384k1-build.log" 2>&1 \
      || die "secp384k1 build failed, see $P521_DIR/secp384k1-build.log"
  fi
  manifest record "$MANIFEST" lib-secp384k1 "$art" "${inputs[@]}"
}

build_secp384k1_bench() {
  local src="$ROOT/tools/secp384k1/secp384k1_bench.c" art="bin/secp384k1_bench"
  local out="$P521_DIR/$art"
  local inputs=("bench_c=$(manifest sha256 "$src")" "compiler=$COMPILER" "cflags=$BENCH_CFLAGS"
    "secp384k1_a=$(manifest sha256 "$P521_DIR/secp384k1/lib/libsecp384k1.a")"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" bench-secp384k1-secp384k1 "$art" "${inputs[@]}"; then
    log "building bench (secp384k1)"
    mkdir -p "$P521_DIR/bin"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -Wall -Wextra -DSECP384K1_COMMIT="\"$SECP384K1_COMMIT\"" \
      -I "$P521_DIR/secp384k1/include" -I "$P521_DIR/secp/include" "$src" \
      "$P521_DIR/secp384k1/lib/libsecp384k1.a" "$P521_DIR/secp/lib/libsecp256k1.a" -o "$out" \
      || die "bench (secp384k1) build failed"
  fi
  manifest record "$MANIFEST" bench-secp384k1-secp384k1 "$art" "${inputs[@]}"
}

build_fast() { # variant extra-cflags...
  local variant="$1"; shift
  local dir="$ROOT/tools/p521/fast" extra="$*"
  local art="bin/p521_bench_$variant" out="$P521_DIR/bin/p521_bench_$variant"
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p521_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p521_fast.c")"
    "bench_c=$(manifest sha256 "$dir/p521_fast_bench.c")"
    "compiler=$COMPILER" "cflags=$BENCH_CFLAGS $extra"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" "bench-$variant" "$art" "${inputs[@]}"; then
    log "building bench ($variant)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.bench.o"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS $extra -Wall -Wextra -I "$dir" -c "$dir/p521_fast.c" -o "$out.fast.o" \
      || die "fast core compile failed ($variant)"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS $extra -Wall -Wextra -I "$dir" -I "$P521_DIR/secp/include" \
      -c "$dir/p521_fast_bench.c" -o "$out.bench.o" || die "bench ($variant) compile failed"
    cc "$out.fast.o" "$out.bench.o" "$P521_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" \
      || die "bench ($variant) link failed"
    rm -f "$out.fast.o" "$out.bench.o"
  fi
  manifest record "$MANIFEST" "bench-$variant" "$art" "${inputs[@]}"
}

build_fast_test() {
  local dir="$ROOT/tools/p521/fast" ossl="$P521_DIR/openssl-nistp"
  local test_cflags="$BENCH_CFLAGS -DP521_COUNT_FALLBACKS"
  local art="bin/test_p521_fast" out="$P521_DIR/bin/test_p521_fast"
  fetch_pinned openssl "$OPENSSL_URL" "$OPENSSL_COMMIT"
  build_openssl openssl-nistp enable-ec_nistp_64_gcc_128
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p521_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p521_fast.c")"
    "test_c=$(manifest sha256 "$dir/test_p521_fast.c")"
    "compiler=$COMPILER" "cflags=$test_cflags"
    "libcrypto_a=$(manifest sha256 "$ossl/lib/libcrypto.a")")
  if ! manifest fresh "$MANIFEST" "test-fast" "$art" "${inputs[@]}"; then
    log "building differential test (fast)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.test.o"
    # shellcheck disable=SC2086
    cc $test_cflags -Wall -Wextra -I "$dir" -c "$dir/p521_fast.c" -o "$out.fast.o" \
      || die "fast core compile failed (test)"
    # shellcheck disable=SC2086
    cc $test_cflags -Wall -Wextra -I "$dir" -I "$ossl/include" \
      -c "$dir/test_p521_fast.c" -o "$out.test.o" || die "test_p521_fast compile failed"
    cc "$out.fast.o" "$out.test.o" "$ossl/lib/libcrypto.a" -lpthread -o "$out" \
      || die "test_p521_fast link failed"
    rm -f "$out.fast.o" "$out.test.o"
  fi
  manifest record "$MANIFEST" "test-fast" "$art" "${inputs[@]}"
}

FAST_X86_FLAGS="-mbmi2 -madx"

build_fast_x86() {
  local dir="$ROOT/tools/p521/fast"
  local c_cflags="$BENCH_CFLAGS -DP521_FAST_X86"
  local asm_cflags="-O2 $FAST_X86_FLAGS"
  local art="bin/p521_bench_fast-x86" out="$P521_DIR/bin/p521_bench_fast-x86"
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p521_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p521_fast.c")"
    "fast_x86_s=$(manifest sha256 "$dir/p521_fast_x86.S")"
    "bench_c=$(manifest sha256 "$dir/p521_fast_bench.c")"
    "compiler=$COMPILER" "cflags=$c_cflags" "asm_cflags=$asm_cflags"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" "bench-fast-x86" "$art" "${inputs[@]}"; then
    log "building bench (fast-x86)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.x86.o" "$out.bench.o"
    # Keep C objects at baseline BENCH_CFLAGS so the CPUID guard cannot execute BMI2/ADX before checking.
    # shellcheck disable=SC2086
    cc $c_cflags -Wall -Wextra -I "$dir" -c "$dir/p521_fast.c" -o "$out.fast.o" \
      || die "fast core compile failed (fast-x86)"
    # shellcheck disable=SC2086
    cc $asm_cflags -c "$dir/p521_fast_x86.S" -o "$out.x86.o" \
      || die "fast x86 asm compile failed (fast-x86)"
    # shellcheck disable=SC2086
    cc $c_cflags -Wall -Wextra -I "$dir" -I "$P521_DIR/secp/include" \
      -c "$dir/p521_fast_bench.c" -o "$out.bench.o" || die "bench (fast-x86) compile failed"
    cc "$out.fast.o" "$out.x86.o" "$out.bench.o" "$P521_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" \
      || die "bench (fast-x86) link failed"
    rm -f "$out.fast.o" "$out.x86.o" "$out.bench.o"
  fi
  manifest record "$MANIFEST" "bench-fast-x86" "$art" "${inputs[@]}"
}

build_fast_x86_test() {
  local dir="$ROOT/tools/p521/fast" ossl="$P521_DIR/openssl-nistp"
  local c_cflags="$BENCH_CFLAGS -DP521_FAST_X86 -DP521_COUNT_FALLBACKS"
  # P521_FAST_X86 also switches on the test's kernel-level checks (test_p521_x86_kernels.h).
  local test_cflags="$c_cflags"
  local asm_cflags="-O2 $FAST_X86_FLAGS"
  local art="bin/test_p521_fast-x86" out="$P521_DIR/bin/test_p521_fast-x86"
  fetch_pinned openssl "$OPENSSL_URL" "$OPENSSL_COMMIT"
  build_openssl openssl-nistp enable-ec_nistp_64_gcc_128
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p521_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p521_fast.c")"
    "fast_x86_s=$(manifest sha256 "$dir/p521_fast_x86.S")"
    "test_c=$(manifest sha256 "$dir/test_p521_fast.c")"
    "test_kernels_h=$(manifest sha256 "$dir/test_p521_x86_kernels.h")"
    "compiler=$COMPILER" "cflags=$c_cflags" "asm_cflags=$asm_cflags" "test_cflags=$test_cflags"
    "libcrypto_a=$(manifest sha256 "$ossl/lib/libcrypto.a")")
  if ! manifest fresh "$MANIFEST" "test-fast-x86" "$art" "${inputs[@]}"; then
    log "building differential test (fast-x86)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.x86.o" "$out.test.o"
    # shellcheck disable=SC2086
    cc $c_cflags -Wall -Wextra -I "$dir" -c "$dir/p521_fast.c" -o "$out.fast.o" \
      || die "fast core compile failed (test-fast-x86)"
    # shellcheck disable=SC2086
    cc $asm_cflags -c "$dir/p521_fast_x86.S" -o "$out.x86.o" \
      || die "fast x86 asm compile failed (test-fast-x86)"
    # shellcheck disable=SC2086
    cc $test_cflags -Wall -Wextra -I "$dir" -I "$ossl/include" \
      -c "$dir/test_p521_fast.c" -o "$out.test.o" || die "test_p521_fast compile failed (fast-x86)"
    cc "$out.fast.o" "$out.x86.o" "$out.test.o" "$ossl/lib/libcrypto.a" -lpthread -o "$out" \
      || die "test_p521_fast link failed (fast-x86)"
    rm -f "$out.fast.o" "$out.x86.o" "$out.test.o"
  fi
  manifest record "$MANIFEST" "test-fast-x86" "$art" "${inputs[@]}"
}

build_p384_fast() { # variant extra-cflags...
  local variant="$1"; shift
  local dir="$ROOT/tools/p384/fast" extra="$*"
  local art="bin/p384_bench_$variant" out="$P521_DIR/bin/p384_bench_$variant"
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p384_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p384_fast.c")"
    "bench_c=$(manifest sha256 "$dir/p384_fast_bench.c")"
    "compiler=$COMPILER" "cflags=$BENCH_CFLAGS $extra"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" "bench-p384-$variant" "$art" "${inputs[@]}"; then
    log "building bench ($variant, P-384)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.bench.o"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS $extra -Wall -Wextra -I "$dir" -c "$dir/p384_fast.c" -o "$out.fast.o" \
      || die "p384 fast core compile failed ($variant)"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS $extra -Wall -Wextra -I "$dir" -I "$P521_DIR/secp/include" \
      -c "$dir/p384_fast_bench.c" -o "$out.bench.o" || die "p384 bench ($variant) compile failed"
    cc "$out.fast.o" "$out.bench.o" "$P521_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" \
      || die "p384 bench ($variant) link failed"
    rm -f "$out.fast.o" "$out.bench.o"
  fi
  manifest record "$MANIFEST" "bench-p384-$variant" "$art" "${inputs[@]}"
}

# tools/p384/fast against libsecp256k1's BIP-340, each over one fixed signature and over pools of
# different ones (the P-384 counterpart of schnorr_pool_bench).
build_p384_pool_bench() {
  local dir="$ROOT/tools/p384/fast" ossl="$P521_DIR/openssl-nistp"
  local art="bin/p384_pool_bench" out="$P521_DIR/bin/p384_pool_bench"
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p384_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p384_fast.c")"
    "pool_c=$(manifest sha256 "$dir/p384_pool_bench.c")"
    "compiler=$COMPILER" "cflags=$BENCH_CFLAGS"
    "libcrypto_a=$(manifest sha256 "$ossl/lib/libcrypto.a")"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" "tool-p384-pool" "$art" "${inputs[@]}"; then
    log "building p384_pool_bench"
    mkdir -p "$P521_DIR/bin"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -Wall -Wextra -I "$dir" -I "$ossl/include" -I "$P521_DIR/secp/include" \
      "$dir/p384_fast.c" "$dir/p384_pool_bench.c" "$ossl/lib/libcrypto.a" \
      "$P521_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" || die "p384_pool_bench build failed"
  fi
  manifest record "$MANIFEST" "tool-p384-pool" "$art" "${inputs[@]}"
}

build_p384_fast_test() {
  local dir="$ROOT/tools/p384/fast" ossl="$P521_DIR/openssl-nistp"
  local art="bin/test_p384_fast" out="$P521_DIR/bin/test_p384_fast"
  fetch_pinned openssl "$OPENSSL_URL" "$OPENSSL_COMMIT"
  build_openssl openssl-nistp enable-ec_nistp_64_gcc_128
  local inputs=(
    "fast_h=$(manifest sha256 "$dir/p384_fast.h")"
    "fast_c=$(manifest sha256 "$dir/p384_fast.c")"
    "test_c=$(manifest sha256 "$dir/test_p384_fast.c")"
    "compiler=$COMPILER" "cflags=$BENCH_CFLAGS"
    "libcrypto_a=$(manifest sha256 "$ossl/lib/libcrypto.a")")
  if ! manifest fresh "$MANIFEST" "test-p384-fast" "$art" "${inputs[@]}"; then
    log "building differential test (fast, P-384)"
    mkdir -p "$P521_DIR/bin"
    rm -f "$out" "$out.fast.o" "$out.test.o"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -Wall -Wextra -I "$dir" -c "$dir/p384_fast.c" -o "$out.fast.o" \
      || die "p384 fast core compile failed (test)"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -Wall -Wextra -I "$dir" -I "$ossl/include" \
      -c "$dir/test_p384_fast.c" -o "$out.test.o" || die "test_p384_fast compile failed"
    cc "$out.fast.o" "$out.test.o" "$ossl/lib/libcrypto.a" -lpthread -o "$out" \
      || die "test_p384_fast link failed"
    rm -f "$out.fast.o" "$out.test.o"
  fi
  manifest record "$MANIFEST" "test-p384-fast" "$art" "${inputs[@]}"
}

# Sensitivity check of the BIP-340 baseline itself: one fixed signature against pools of different ones.
build_pool_bench() {
  local src="$ROOT/tools/secp/schnorr_pool_bench.c" art="bin/schnorr_pool_bench"
  local out="$P521_DIR/$art"
  local inputs=("bench_c=$(manifest sha256 "$src")" "compiler=$COMPILER" "cflags=$BENCH_CFLAGS"
    "secp_a=$(manifest sha256 "$P521_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" tool-schnorr-pool "$art" "${inputs[@]}"; then
    log "building schnorr_pool_bench"
    mkdir -p "$P521_DIR/bin"
    # shellcheck disable=SC2086
    cc $BENCH_CFLAGS -Wall -Wextra -I "$P521_DIR/secp/include" "$src" \
      "$P521_DIR/secp/lib/libsecp256k1.a" -o "$out" || die "schnorr_pool_bench build failed"
  fi
  manifest record "$MANIFEST" tool-schnorr-pool "$art" "${inputs[@]}"
}

build_impl() { # variant
  case "$1" in
    openssl)
      fetch_pinned openssl "$OPENSSL_URL" "$OPENSSL_COMMIT"
      build_openssl openssl ;;
    openssl-nistp)
      fetch_pinned openssl "$OPENSSL_URL" "$OPENSSL_COMMIT"
      build_openssl openssl-nistp enable-ec_nistp_64_gcc_128 ;;
    awslc)
      fetch_pinned aws-lc "$AWSLC_URL" "$AWSLC_COMMIT"
      build_cmake_crypto awslc "$SRC_DIR/aws-lc" -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DDISABLE_GO=ON ;;
    boringssl)
      fetch_pinned boringssl "$BORINGSSL_URL" "$BORINGSSL_COMMIT"
      build_cmake_crypto boringssl "$SRC_DIR/boringssl" -DBUILD_TESTING=OFF ;;
    fast)
      build_fast fast
      build_fast_test
      build_p384_fast fast
      build_p384_fast_test
      build_p384_pool_bench
      return ;;
    fast-portable)
      build_fast fast-portable -DP521_FAST_PORTABLE
      build_p384_fast fast-portable -DP384_FAST_PORTABLE
      return ;;
    fast-x86)
      if [ "$(uname -m)" != "x86_64" ]; then
        log "skipping fast-x86 (host arch is $(uname -m), requires x86_64)"
        return
      fi
      build_fast_x86
      build_fast_x86_test
      return ;;
    secp384k1)
      fetch_pinned secp384k1 "$SECP384K1_URL" "$SECP384K1_COMMIT"
      build_secp384k1
      build_secp384k1_bench
      return ;;
    *) die "unknown implementation $1" ;;
  esac
  build_bench "$1"
}

main() {
  mkdir -p "$P521_DIR"
  command -v perl >/dev/null || die "perl is required (OpenSSL's Configure)"
  COMPILER="$(cc --version 2>&1 | sed -n 1p)"
  CMAKE_VERSION="$(cmake --version 2>&1 | sed -n 1p)"
  [ -n "$COMPILER" ] || die "cannot read cc --version"
  manifest set "$MANIFEST" compiler "$COMPILER"
  local bitcoin
  bitcoin="$(find_bitcoin)" # a failure inside $(...) passed as an argument would not stop set -e
  build_secp "$bitcoin"
  build_pool_bench
  local impl
  for impl in $P521_IMPLS; do build_impl "$impl"; done
  log "done; manifest at $MANIFEST"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main; fi
