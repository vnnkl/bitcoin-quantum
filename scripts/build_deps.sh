#!/usr/bin/env bash
# Idempotent: clone pinned sources, build liboqs (strict + native), secp256k1, bench binaries,
# and write $BUILD_DIR/manifest.json (sources, flags, compiler, artifact sha256).
# An artifact is reused only if the manifest records the same inputs and its hash still matches.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="${VENDOR_DIR:-$ROOT/vendor}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
MANIFEST="$BUILD_DIR/manifest.json"
MANIFEST_PY="$ROOT/scripts/manifest.py"

LIBOQS_URL=https://github.com/open-quantum-safe/liboqs.git
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183   # tag 0.16.0
BITCOIN_URL=https://github.com/bitcoin/bitcoin.git
BITCOIN_COMMIT=f0de87f040621468b956f01f526a43a010310501  # v32.1
PROTO_URL=https://github.com/DarkincStudio/bitcoin-pq-softfork.git
PROTO_COMMIT=486de726b3e60d3f075b860e0c6fe84af09d02df

log() { printf '[build_deps] %s\n' "$*"; }
die() { printf '[build_deps] ERROR: %s\n' "$*" >&2; exit 1; }
manifest() { python3 "$MANIFEST_PY" "$@"; }

require_clean() { # dir
  local dirty
  dirty="$(git -C "$1" status --porcelain)" || die "cannot read git status of $1"
  [ -z "$dirty" ] || die "$1 has local changes, refusing to build from it:
$dirty"
}

# Clone into a staging dir and rename into place only after the commit is verified, so an
# interrupted fetch never leaves a half-initialised checkout at $VENDOR_DIR/$1.
fetch_pinned() { # name url commit
  local dir="$VENDOR_DIR/$1" stage="$VENDOR_DIR/.staging-$1"
  if [ -e "$dir" ]; then
    local head
    head="$(git -C "$dir" rev-parse HEAD)" || die "$dir exists but is not a usable git checkout; remove it and rerun"
    [ "$head" = "$3" ] || die "$dir is at $head, expected $3"
    log "$1 present at $3"
  else
    log "cloning $1 at $3"
    mkdir -p "$VENDOR_DIR"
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

# Fails unless the header is readable and defines no CPU extension, arch-specific algorithm variant,
# distribution build or OpenSSL use. liboqs leaves a disabled option undefined, so any match is a failure.
# The exception is SSE and SSE2: liboqs defines them on every x86_64 build, every x86_64 CPU has them,
# and liboqs 0.16.0 reads them only in tests/system_info.c. The prototype's x86_64 build has them too.
X86_64_BASELINE='OQS_USE_SSE2?_INSTRUCTIONS'
STRICT_BAD_DEFINES='OQS_(USE_[A-Za-z0-9_]*_INSTRUCTIONS|USE_OPENSSL|USE_[A-Za-z0-9_]*_OPENSSL|ENABLE_SHA3_xkcp_low_avx2|ENABLE_SIG_[A-Za-z0-9_]*_(aarch64|avx2|x86_64)|DIST_[A-Za-z0-9_]*BUILD)'
check_strict_header() { # oqsconfig.h
  [ -r "$1" ] || die "cannot read $1"
  local bad rc=0
  bad="$(grep -E "^[[:space:]]*#[[:space:]]*define[[:space:]]+${STRICT_BAD_DEFINES}([[:space:]]|\$)" "$1")" || rc=$?
  [ "$rc" -le 1 ] || die "grep failed on $1 (exit $rc)"
  bad="$(printf '%s\n' "$bad" | grep -vE "define[[:space:]]+${X86_64_BASELINE}([[:space:]]|\$)" || true)"
  [ -z "$bad" ] || die "strict liboqs has CPU extensions enabled:
$bad"
}

oqs_version() { # oqsconfig.h
  local v
  v="$(sed -n 's/^#define OQS_VERSION_TEXT "\(.*\)"$/\1/p' "$1")"
  [ -n "$v" ] || die "no OQS_VERSION_TEXT in $1"
  printf '%s' "$v"
}

OQS_COMMON=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
  "-DOQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_slh_dsa_pure_sha2_128s;SIG_falcon_padded_512"
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF
  -DOQS_OPT_TARGET=generic -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  -DCMAKE_INSTALL_LIBDIR=lib)
OQS_NATIVE=(-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF -DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF)
# OQS_USE_ARM_SHA3_INSTRUCTIONS has no codegen effect in liboqs 0.16.0; it is kept off defensively.
# gcc_clang_intrinsics.cmake re-enables AVX512 when AVX512BW, DQ and F are all set, so those are off too.
OQS_STRICT=("${OQS_NATIVE[@]}"
  -DOQS_ENABLE_SIG_ml_dsa_44_aarch64=OFF -DOQS_ENABLE_SIG_falcon_padded_512_aarch64=OFF
  -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF
  -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF
  -DOQS_USE_AES_INSTRUCTIONS=OFF
  -DOQS_USE_AVX_INSTRUCTIONS=OFF -DOQS_USE_AVX2_INSTRUCTIONS=OFF
  -DOQS_USE_AVX512BW_INSTRUCTIONS=OFF -DOQS_USE_AVX512DQ_INSTRUCTIONS=OFF
  -DOQS_USE_AVX512F_INSTRUCTIONS=OFF -DOQS_USE_AVX512_INSTRUCTIONS=OFF
  -DOQS_USE_SHA3_AVX512VL=OFF)

COMPILER=""
CMAKE_VERSION=""

build_oqs() { # variant flags...
  local variant="$1"; shift
  local src="$VENDOR_DIR/liboqs" bld="$BUILD_DIR/oqs-$variant" inst="$BUILD_DIR/oqs-install-$variant"
  local art="oqs-install-$variant/lib/liboqs.a" f
  local inputs=("commit=$LIBOQS_COMMIT" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${OQS_COMMON[@]}" "$@"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" "oqs-$variant" "$art" "${inputs[@]}"; then
    log "building liboqs ($variant)"
    rm -rf "$bld" "$inst"
    cmake -S "$src" -B "$bld" "${OQS_COMMON[@]}" "$@" -DCMAKE_INSTALL_PREFIX="$inst" >"$BUILD_DIR/oqs-$variant-cmake.log" 2>&1 \
      || die "liboqs $variant configure failed, see $BUILD_DIR/oqs-$variant-cmake.log"
    cmake --build "$bld" >"$BUILD_DIR/oqs-$variant-build.log" 2>&1 \
      || die "liboqs $variant build failed, see $BUILD_DIR/oqs-$variant-build.log"
    cmake --install "$bld" >>"$BUILD_DIR/oqs-$variant-build.log" 2>&1 \
      || die "liboqs $variant install failed, see $BUILD_DIR/oqs-$variant-build.log"
  fi
  local hdr="$inst/include/oqs/oqsconfig.h" version
  if [ "$variant" = strict ]; then
    check_strict_header "$hdr"
    log "strict oqsconfig.h clean"
  fi
  version="$(oqs_version "$hdr")"
  if [ "$variant" = strict ]; then
    manifest set "$MANIFEST" liboqs_version "$version"
  fi
  manifest record "$MANIFEST" "oqs-$variant" "$art" "${inputs[@]}"
}

build_secp() {
  local src="$VENDOR_DIR/bitcoin/src/secp256k1" bld="$BUILD_DIR/secp-build" inst="$BUILD_DIR/secp"
  local art="secp/lib/libsecp256k1.a" f
  # Option set mirrors Bitcoin Core's cmake/secp256k1.cmake (modules, hidden visibility, no tests,
  # benchmarks, examples), plus PIC and an explicit libdir. Release stands in for Core's RelWithDebInfo flags.
  local flags=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
    -DCMAKE_C_VISIBILITY_PRESET=hidden -DSECP256K1_ENABLE_API_VISIBILITY_ATTRIBUTES=OFF
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_LIBDIR=lib
    -DSECP256K1_ENABLE_MODULE_ECDH=OFF -DSECP256K1_ENABLE_MODULE_RECOVERY=ON
    -DSECP256K1_ENABLE_MODULE_MUSIG=ON -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON
    -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON
    -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF
    -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_EXAMPLES=OFF)
  local inputs=("commit=$BITCOIN_COMMIT" "compiler=$COMPILER" "cmake=$CMAKE_VERSION")
  for f in "${flags[@]}"; do inputs+=("flag=$f"); done
  if ! manifest fresh "$MANIFEST" secp "$art" "${inputs[@]}"; then
    log "building secp256k1"
    rm -rf "$bld" "$inst"
    cmake -S "$src" -B "$bld" "${flags[@]}" -DCMAKE_INSTALL_PREFIX="$inst" >"$BUILD_DIR/secp-cmake.log" 2>&1 \
      || die "secp256k1 configure failed, see $BUILD_DIR/secp-cmake.log"
    cmake --build "$bld" >"$BUILD_DIR/secp-build.log" 2>&1 || die "secp256k1 build failed, see $BUILD_DIR/secp-build.log"
    cmake --install "$bld" >>"$BUILD_DIR/secp-build.log" 2>&1 || die "secp256k1 install failed, see $BUILD_DIR/secp-build.log"
  fi
  manifest secp-flags "$MANIFEST" "$bld/CMakeCache.txt"
  manifest record "$MANIFEST" secp "$art" "${inputs[@]}"
}

build_bench() { # variant
  local art="bin/pq_verify_bench_$1" inst="$BUILD_DIR/oqs-install-$1"
  local out="$BUILD_DIR/$art" flags="-O2 -std=c++17"
  local inputs=("commit=$PROTO_COMMIT" "compiler=$COMPILER" "flags=$flags"
    "liboqs_a=$(manifest sha256 "$inst/lib/liboqs.a")"
    "secp_a=$(manifest sha256 "$BUILD_DIR/secp/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" "bench-$1" "$art" "${inputs[@]}"; then
    log "building bench ($1)"
    mkdir -p "$BUILD_DIR/bin"
    rm -f "$out"
    # shellcheck disable=SC2086
    c++ $flags "$VENDOR_DIR/bitcoin-pq-softfork/tools/pq_verify_bench.cpp" \
      -I "$inst/include" -I "$VENDOR_DIR/bitcoin/src/secp256k1/include" \
      "$inst/lib/liboqs.a" "$BUILD_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out" \
      || die "bench ($1) build failed"
  fi
  manifest record "$MANIFEST" "bench-$1" "$art" "${inputs[@]}"
}

main() {
  mkdir -p "$BUILD_DIR"
  COMPILER="$(c++ --version 2>&1 | sed -n 1p)"
  CMAKE_VERSION="$(cmake --version 2>&1 | sed -n 1p)"
  [ -n "$COMPILER" ] || die "cannot read c++ --version"
  manifest set "$MANIFEST" compiler "$COMPILER"
  fetch_pinned liboqs "$LIBOQS_URL" "$LIBOQS_COMMIT"
  fetch_pinned bitcoin "$BITCOIN_URL" "$BITCOIN_COMMIT"
  fetch_pinned bitcoin-pq-softfork "$PROTO_URL" "$PROTO_COMMIT"
  build_oqs strict "${OQS_STRICT[@]}"
  build_oqs native "${OQS_NATIVE[@]}"
  build_secp
  build_bench strict
  build_bench native
  log "done; manifest at $MANIFEST"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main; fi
