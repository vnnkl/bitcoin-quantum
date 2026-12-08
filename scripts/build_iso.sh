#!/usr/bin/env bash
# Idempotent: build the two SQIsign verify benches against the libsecp256k1 that scripts/build_p521.sh
# builds (Core v32.1's subtree with Core's flags), and write $ISO_DIR/manifest.json.
#
#   sqisign-c    the SQIsign team's C implementation (NIST round-3 tag nist-v3), level I, its optimised
#                field arithmetic for this CPU: SQISIGN_BUILD_TYPE=arm64 on arm64, broadwell on x86_64
#   sqisign-rs   anchorageoss/sqisign-rs, level I, standard and dimension-4 compact formats
#
# Env: ISO_DIR (default ./build/iso; the C sources in $ISO_DIR/src), P521_DIR (default ./build/p521,
# must hold secp/), JOBS (default 8). Needs cmake, ninja, a C compiler and cargo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ISO_DIR="${ISO_DIR:-$ROOT/build/iso}"
P521_DIR="${P521_DIR:-$ROOT/build/p521}"
SECP="$P521_DIR/secp"
MANIFEST="$ISO_DIR/manifest.json"
JOBS="${JOBS:-8}"

SQISIGN_URL=https://github.com/SQISign/the-sqisign.git
SQISIGN_COMMIT=6d017708db403bf83977fa70770fc4f7f9e9ff21   # tag nist-v3
SQISIGN_RS_URL=https://github.com/anchorageoss/sqisign-rs
SQISIGN_RS_COMMIT=3ec7ce3c1bfe738e148b74c29c78e36a2a3393a9 # main, 2026-12-08; pinned in tools/iso/rs/Cargo.toml

log() { printf '[build_iso] %s\n' "$*" >&2; }
die() { printf '[build_iso] ERROR: %s\n' "$*" >&2; exit 1; }
manifest() { python3 "$ROOT/scripts/manifest.py" "$@"; }

fetch_sqisign() {
  local dir="$ISO_DIR/src/the-sqisign" stage="$ISO_DIR/src/.staging-the-sqisign"
  if [ ! -e "$dir" ]; then
    log "cloning the-sqisign at $SQISIGN_COMMIT"
    mkdir -p "$ISO_DIR/src"
    rm -rf "$stage"
    mkdir "$stage"
    git -C "$stage" init -q
    git -C "$stage" remote add origin "$SQISIGN_URL"
    git -C "$stage" fetch -q --depth 1 origin "$SQISIGN_COMMIT" || die "fetch of the-sqisign failed"
    git -C "$stage" checkout -q FETCH_HEAD
    mv "$stage" "$dir"
  fi
  [ "$(git -C "$dir" rev-parse HEAD)" = "$SQISIGN_COMMIT" ] || die "$dir is not at $SQISIGN_COMMIT"
  [ -z "$(git -C "$dir" status --porcelain)" ] || die "$dir has local changes"
  manifest source "$MANIFEST" the-sqisign "$SQISIGN_URL" "$SQISIGN_COMMIT"
  printf '%s' "$dir"
}

sqisign_build_type() {
  case "$(uname -m)" in
    arm64 | aarch64) echo arm64 ;;
    x86_64 | amd64) echo broadwell ;;
    *) echo ref ;;
  esac
}

build_c() { # src
  local src="$1" type bld="$ISO_DIR/sqisign-c-build" art="bin/sqisign_bench_sqisign-c"
  type="$(sqisign_build_type)"
  local inputs=("commit=$SQISIGN_COMMIT" "build_type=$type" "compiler=$COMPILER" "cmake=$CMAKE_VERSION"
    "bench_c=$(manifest sha256 "$ROOT/tools/iso/sqisign_bench.c")"
    "cmakelists=$(manifest sha256 "$ROOT/tools/iso/CMakeLists.txt")"
    "secp_a=$(manifest sha256 "$SECP/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" bench-sqisign-c "$art" "${inputs[@]}"; then
    log "building sqisign-c ($type)"
    rm -rf "$bld"
    cmake -S "$ROOT/tools/iso" -B "$bld" -GNinja -DCMAKE_BUILD_TYPE=Release -DSQISIGN_SRC="$src" \
      -DSQISIGN_BUILD_TYPE="$type" -DSECP_PREFIX="$SECP" -DISO_IMPL="sqisign-c-$type" \
      >"$ISO_DIR/sqisign-c-cmake.log" 2>&1 || die "sqisign-c configure failed, see $ISO_DIR/sqisign-c-cmake.log"
    cmake --build "$bld" -j "$JOBS" --target sqisign_bench >"$ISO_DIR/sqisign-c-build.log" 2>&1 \
      || die "sqisign-c build failed, see $ISO_DIR/sqisign-c-build.log"
    mkdir -p "$ISO_DIR/bin"
    cp "$bld/sqisign_bench" "$ISO_DIR/$art"
  fi
  manifest record "$MANIFEST" bench-sqisign-c "$art" "${inputs[@]}"
}

build_rs() {
  local crate="$ROOT/tools/iso/rs" target="$ISO_DIR/rs-target" art="bin/sqisign_bench_sqisign-rs" rustc
  rustc="$(rustc --version 2>&1)"
  local inputs=("commit=$SQISIGN_RS_COMMIT" "rustc=$rustc"
    "main_rs=$(manifest sha256 "$crate/src/main.rs")" "cargo_lock=$(manifest sha256 "$crate/Cargo.lock")"
    "secp_a=$(manifest sha256 "$SECP/lib/libsecp256k1.a")")
  if ! manifest fresh "$MANIFEST" bench-sqisign-rs "$art" "${inputs[@]}"; then
    log "building sqisign-rs"
    (cd "$crate" && SECP_PREFIX="$SECP" CARGO_TARGET_DIR="$target" cargo build --release --locked) \
      >"$ISO_DIR/sqisign-rs-build.log" 2>&1 || die "sqisign-rs build failed, see $ISO_DIR/sqisign-rs-build.log"
    mkdir -p "$ISO_DIR/bin"
    cp "$target/release/sqisign_rs_bench" "$ISO_DIR/$art"
  fi
  manifest source "$MANIFEST" sqisign-rs "$SQISIGN_RS_URL" "$SQISIGN_RS_COMMIT"
  manifest record "$MANIFEST" bench-sqisign-rs "$art" "${inputs[@]}"
}

main() {
  mkdir -p "$ISO_DIR"
  [ -f "$SECP/lib/libsecp256k1.a" ] || die "no libsecp256k1 at $SECP; run scripts/build_p521.sh first"
  command -v cargo >/dev/null || die "cargo is required for sqisign-rs"
  COMPILER="$(cc --version 2>&1 | sed -n 1p)"
  CMAKE_VERSION="$(cmake --version 2>&1 | sed -n 1p)"
  manifest set "$MANIFEST" compiler "$COMPILER"
  build_c "$(fetch_sqisign)"
  build_rs
  log "done; manifest at $MANIFEST"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main; fi
