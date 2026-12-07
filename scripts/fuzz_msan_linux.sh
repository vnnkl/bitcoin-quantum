#!/usr/bin/env bash
# MemorySanitizer + libFuzzer run of the three liboqs verifiers (tools/fuzz/oqs_verify_fuzz.c),
# in a Linux container because MSan does not exist on macOS. liboqs is built with the same
# strict flags as scripts/build_deps.sh. Sources are mounted read-only.
#
# Usage: scripts/fuzz_msan_linux.sh <seed dir> <out dir> <seconds> <fork jobs>
#   e.g. scripts/fuzz_msan_linux.sh build/fuzz/seeds/oqs_verify build/fuzz/msan 1800 2
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=build_deps.sh
source "$ROOT/scripts/build_deps.sh"
SEEDS="$(cd "${1:?seed dir}" && pwd)"
mkdir -p "${2:?out dir}"
OUT="$(cd "$2" && pwd)"
SECONDS_TOTAL="${3:?seconds}"
JOBS="${4:?fork jobs}"
IMAGE="${IMAGE:-ubuntu:24.04}"
LLVM_V="${LLVM_V:-18}"

printf '%s\n' "${OQS_COMMON[@]}" "${OQS_STRICT[@]}" > "$OUT/oqs-flags.txt"

docker run --rm -i -v "$VENDOR_DIR/liboqs:/src/liboqs:ro" -v "$ROOT/tools/fuzz:/harness:ro" \
  -v "$SEEDS:/seeds:ro" -v "$OUT:/out" "$IMAGE" bash -s "$LLVM_V" "$SECONDS_TOTAL" "$JOBS" <<'EOF'
set -euo pipefail
V="$1" T="$2" J="$3"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends "clang-$V" "libclang-rt-$V-dev" "llvm-$V" cmake ninja-build >/dev/null
CC="clang-$V"
mapfile -t FLAGS < /out/oqs-flags.txt
SAN="-fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer -g"
{
  echo "compiler: $($CC --version | head -1)"
  echo "uname: $(uname -srm)"
  echo "liboqs cflags: $SAN -fsanitize=fuzzer-no-link"
  echo "harness: $SAN -fsanitize=fuzzer"
} > /out/environment.txt
cmake -S /src/liboqs -B /tmp/oqs "${FLAGS[@]}" -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_C_FLAGS="$SAN -fsanitize=fuzzer-no-link" -DCMAKE_INSTALL_PREFIX=/tmp/oqs-install > /out/oqs-cmake.log 2>&1
cmake --build /tmp/oqs -j "$J" > /out/oqs-build.log 2>&1
cmake --install /tmp/oqs >> /out/oqs-build.log 2>&1
if grep -E '^#define OQS_(USE_[A-Z0-9_]*_INSTRUCTIONS|ENABLE_SIG_[a-z0-9_]*_(aarch64|avx2|x86_64)|DIST_BUILD)' /tmp/oqs-install/include/oqs/oqsconfig.h; then
  echo "liboqs is not strict" >&2; exit 1
fi
$CC $SAN -fsanitize=fuzzer -I/tmp/oqs-install/include /harness/oqs_verify_fuzz.c /tmp/oqs-install/lib/liboqs.a -o /tmp/oqs_verify_fuzz
mkdir -p /out/corpus /out/artifacts
export MSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
export MSAN_SYMBOLIZER_PATH="/usr/lib/llvm-$V/bin/llvm-symbolizer"
/tmp/oqs_verify_fuzz -runs=0 /seeds > /out/seed-replay.log 2>&1
cd /out
/tmp/oqs_verify_fuzz -fork="$J" -max_total_time="$T" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
  -timeout=10 -rss_limit_mb=4096 -max_len=9000 -artifact_prefix=/out/artifacts/ /out/corpus /seeds > /out/fuzz.log 2>&1 || true
ls /out/artifacts | wc -l > /out/artifact-count.txt
EOF
echo "done: $OUT (fuzz.log, artifacts/, corpus/)"
