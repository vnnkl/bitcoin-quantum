#!/usr/bin/env bash
# Idempotent: clone pinned sources, build liboqs (strict + native), secp256k1, bench binaries.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="${VENDOR_DIR:-$ROOT/vendor}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"

LIBOQS_URL=https://github.com/open-quantum-safe/liboqs.git
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183   # tag 0.16.0
BITCOIN_URL=https://github.com/bitcoin/bitcoin.git
BITCOIN_COMMIT=f0de87f040621468b956f01f526a43a010310501  # v32.1
PROTO_URL=https://github.com/DarkincStudio/bitcoin-pq-softfork.git
PROTO_COMMIT=486de726b3e60d3f075b860e0c6fe84af09d02df

log() { printf '[build_deps] %s\n' "$*"; }
die() { printf '[build_deps] ERROR: %s\n' "$*" >&2; exit 1; }

fetch_pinned() { # name url commit
  local dir="$VENDOR_DIR/$1"
  if [ -d "$dir/.git" ] || [ -f "$dir/.git" ]; then
    local head; head="$(git -C "$dir" rev-parse HEAD)"
    [ "$head" = "$3" ] || die "$dir is at $head, expected $3"
    log "$1 present at $3"; return
  fi
  log "cloning $1 at $3"
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin "$2"
  git -C "$dir" fetch -q --depth 1 origin "$3"
  git -C "$dir" checkout -q FETCH_HEAD
  [ "$(git -C "$dir" rev-parse HEAD)" = "$3" ] || die "$1 checkout mismatch"
}

OQS_COMMON=(-GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
  "-DOQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_slh_dsa_pure_sha2_128s;SIG_falcon_padded_512"
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF
  -DOQS_OPT_TARGET=generic -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
OQS_NATIVE=(-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF -DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF)
OQS_STRICT=("${OQS_NATIVE[@]}"
  -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF
  -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF
  -DOQS_USE_AVX_INSTRUCTIONS=OFF -DOQS_USE_AVX2_INSTRUCTIONS=OFF
  -DOQS_USE_AVX512_INSTRUCTIONS=OFF -DOQS_USE_SHA3_AVX512VL=OFF)

build_oqs() { # variant flags...
  local variant="$1"; shift
  local src="$VENDOR_DIR/liboqs" bld="$BUILD_DIR/oqs-$variant" inst="$BUILD_DIR/oqs-install-$variant"
  if [ ! -f "$inst/lib/liboqs.a" ]; then
    log "building liboqs ($variant)"
    cmake -S "$src" -B "$bld" "${OQS_COMMON[@]}" "$@" -DCMAKE_INSTALL_PREFIX="$inst" >"$BUILD_DIR/oqs-$variant-cmake.log" 2>&1 \
      || die "liboqs $variant configure failed, see $BUILD_DIR/oqs-$variant-cmake.log"
    cmake --build "$bld" >"$BUILD_DIR/oqs-$variant-build.log" 2>&1 \
      || die "liboqs $variant build failed, see $BUILD_DIR/oqs-$variant-build.log"
    cmake --install "$bld" >>"$BUILD_DIR/oqs-$variant-build.log" 2>&1
  fi
  if [ "$variant" = strict ]; then
    local bad
    bad="$(grep -E '^#define OQS_(USE_(ARM|AVX|SHA3_AVX)|ENABLE_SIG_.*_(aarch64|avx2|x86_64))' "$inst/include/oqs/oqsconfig.h" || true)"
    [ -z "$bad" ] || die "strict liboqs has CPU extensions enabled:
$bad"
    log "strict oqsconfig.h clean"
  fi
}

build_secp() {
  local src="$VENDOR_DIR/bitcoin/src/secp256k1" bld="$BUILD_DIR/secp-build" inst="$BUILD_DIR/secp"
  [ -f "$inst/lib/libsecp256k1.a" ] && return
  log "building secp256k1"
  cmake -S "$src" -B "$bld" -GNinja -DCMAKE_BUILD_TYPE=Release \
    -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
    -DSECP256K1_BUILD_BENCHMARK=OFF -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_INSTALL_PREFIX="$inst" >"$BUILD_DIR/secp-cmake.log" 2>&1 \
    || die "secp256k1 configure failed, see $BUILD_DIR/secp-cmake.log"
  cmake --build "$bld" >"$BUILD_DIR/secp-build.log" 2>&1 || die "secp256k1 build failed"
  cmake --install "$bld" >>"$BUILD_DIR/secp-build.log" 2>&1
}

build_bench() { # variant
  local out="$BUILD_DIR/bin/pq_verify_bench_$1" inst="$BUILD_DIR/oqs-install-$1"
  [ -x "$out" ] && return
  log "building bench ($1)"
  mkdir -p "$BUILD_DIR/bin"
  c++ -O2 -std=c++17 "$VENDOR_DIR/bitcoin-pq-softfork/tools/pq_verify_bench.cpp" \
    -I "$inst/include" -I "$VENDOR_DIR/bitcoin/src/secp256k1/include" \
    "$inst/lib/liboqs.a" "$BUILD_DIR/secp/lib/libsecp256k1.a" -lpthread -o "$out"
}

mkdir -p "$BUILD_DIR"
fetch_pinned liboqs "$LIBOQS_URL" "$LIBOQS_COMMIT"
fetch_pinned bitcoin "$BITCOIN_URL" "$BITCOIN_COMMIT"
fetch_pinned bitcoin-pq-softfork "$PROTO_URL" "$PROTO_COMMIT"
build_oqs strict "${OQS_STRICT[@]}"
build_oqs native "${OQS_NATIVE[@]}"
build_secp
build_bench strict
build_bench native
log "done"
