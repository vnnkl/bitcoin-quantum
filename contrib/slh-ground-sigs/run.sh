#!/bin/sh
# Time the SLH-DSA-SHA2-128s signatures in sigs.bin (one typical, four ground) against
# BIP340 Schnorr verification, with your own liboqs and libsecp256k1. See README.md.
set -eu

KIT=$(cd "$(dirname "$0")" && pwd)
ROUNDS=${ROUNDS:-5}
K=${K:-1001}
CC=${CC:-cc}
WEIGHT=1100

die() {
  code=$1
  shift
  printf 'run.sh: %s\n' "$*" >&2
  exit "$code"
}

usage() {
  cat >&2 <<'EOF'
usage: run.sh <liboqs-prefix> <libsecp256k1-prefix | bitcoin-core-build-dir>

  liboqs-prefix   liboqs 0.16.0 install dir with include/oqs/oqs.h and lib/liboqs.a,
                  e.g. the prototype's oqs-install-portable
  second argument a libsecp256k1 install dir (include/, lib/libsecp256k1.a), or a
                  Bitcoin Core CMake build dir such as bitcoin/build-pq

environment: ROUNDS (default 5), K samples per round (default 1001, max 1001),
             CC (default cc), OUT_DIR (default <kit>/out/<host>-<utc time>)
EOF
  exit 64
}

is_count() {
  case $1 in '' | *[!0-9]*) return 1 ;; esac
  [ "$1" -ge 1 ] && [ "$1" -le "$2" ]
}

# find_lib <prefix> <name>: print <prefix>/lib/<name>, lib64/<name> or lib/<multiarch>/<name>.
find_lib() {
  for f in "$1/lib/$2" "$1/lib64/$2" "$1"/lib/*/"$2"; do
    [ -f "$f" ] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

loadavg() {
  if [ -r /proc/loadavg ]; then
    cut -d' ' -f1-3 /proc/loadavg
  else
    sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' | awk '{print $1, $2, $3}'
  fi
}

cpu_model() {
  m=
  if [ -r /proc/cpuinfo ]; then
    m=$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)
  else
    m=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)
  fi
  printf '%s\n' "${m:-unknown $(uname -m)}"
}

# x86_64 user space on an ARM kernel (Rosetta, QEMU): the timings say nothing about x86.
emulated() {
  [ "$(uname -m)" = x86_64 ] && grep -q '^CPU implementer' /proc/cpuinfo 2>/dev/null
}

[ $# -eq 2 ] || usage
is_count "$ROUNDS" 100 || die 64 "ROUNDS must be an integer from 1 to 100, got '$ROUNDS'"
is_count "$K" 1001 || die 64 "K must be an integer from 1 to 1001, got '$K'"
command -v "$CC" >/dev/null 2>&1 || die 69 "C compiler '$CC' not found; install gcc or set CC"

OQS=$1
[ -d "$OQS" ] || die 66 "liboqs prefix '$OQS': no such directory"
OQS_CFG=$OQS/include/oqs/oqsconfig.h
[ -f "$OQS/include/oqs/oqs.h" ] ||
  die 66 "liboqs prefix '$OQS' has no include/oqs/oqs.h; pass the install dir (e.g. oqs-install-portable), not the build dir"
OQS_LIB=$(find_lib "$OQS" liboqs.a) ||
  die 66 "liboqs prefix '$OQS' has no lib/liboqs.a; a static liboqs (BUILD_SHARED_LIBS=OFF) is needed"

SECP=$2
[ -d "$SECP" ] || die 66 "libsecp256k1 location '$SECP': no such directory"
if [ -f "$SECP/include/secp256k1_schnorrsig.h" ] && SECP_LIB=$(find_lib "$SECP" libsecp256k1.a); then
  SECP_INC=$SECP/include
  SECP_KIND="install prefix"
elif [ -f "$SECP/src/secp256k1/lib/libsecp256k1.a" ]; then
  SECP_LIB=$SECP/src/secp256k1/lib/libsecp256k1.a
  SRC=$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$SECP/CMakeCache.txt" 2>/dev/null || true)
  SECP_INC=${SRC:-$SECP/..}/src/secp256k1/include
  [ -f "$SECP_INC/secp256k1_schnorrsig.h" ] ||
    die 66 "found $SECP_LIB but not its headers in $SECP_INC"
  SECP_KIND="Bitcoin Core build"
else
  die 66 "'$SECP' holds no libsecp256k1: expected include/secp256k1_schnorrsig.h with lib/libsecp256k1.a (an install prefix), or src/secp256k1/lib/libsecp256k1.a (a Bitcoin Core build dir)"
fi

SIGS=$KIT/sigs.bin
[ "$(sha256 "$SIGS")" = "$(cut -d' ' -f1 "$KIT/sigs.bin.sha256")" ] ||
  die 65 "$SIGS does not match sigs.bin.sha256; fetch the kit again"

OUT=${OUT_DIR:-$KIT/out/$(uname -n)-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$OUT"
rm -f "$OUT"/round*.csv
EXTRA_LIBS=
if grep -q '^#define OQS_USE_OPENSSL' "$OQS_CFG" 2>/dev/null; then EXTRA_LIBS=-lcrypto; fi
"$CC" -O2 -std=gnu11 -I"$OQS/include" -I"$SECP_INC" "$KIT/slh_time.c" "$OQS_LIB" "$SECP_LIB" \
  $EXTRA_LIBS -lpthread -o "$OUT/slh_time" ||
  die 70 "building the timer failed (compiler output above)"

OQS_VERSION=$(sed -n 's/^#define OQS_VERSION_TEXT "\(.*\)"/\1/p' "$OQS_CFG" 2>/dev/null)
OQS_EXT=$(sed -n 's/^#define OQS_USE_\(.*\)_INSTRUCTIONS 1/\1/p' "$OQS_CFG" 2>/dev/null | tr '\n' ' ')
OQS_DIST=off
if grep -q '^#define OQS_DIST_BUILD' "$OQS_CFG" 2>/dev/null; then OQS_DIST=ON; fi
[ "$OQS_VERSION" = 0.16.0 ] || echo "warning: liboqs $OQS_VERSION, the prototype pins 0.16.0" >&2
[ "$OQS_DIST" = off ] || echo "warning: liboqs has OQS_DIST_BUILD=ON; consensus uses the portable build" >&2

{
  echo "date_utc     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host         $(uname -srm)"
  echo "cpu          $(cpu_model)"
  echo "compiler     $("$CC" --version 2>/dev/null | head -n 1)"
  echo "liboqs       $OQS_VERSION dist_build=$OQS_DIST cpu_ext=[${OQS_EXT% }] $OQS_LIB"
  echo "liboqs.a     sha256 $(sha256 "$OQS_LIB")"
  echo "secp256k1    $SECP_KIND $SECP_LIB"
  echo "libsecp.a    sha256 $(sha256 "$SECP_LIB")"
  echo "slh_time     sha256 $(sha256 "$OUT/slh_time")"
  echo "sigs.bin     sha256 $(sha256 "$SIGS")"
  echo "rounds       $ROUNDS x k=$K"
  if emulated; then echo "WARNING      x86_64 emulated on an ARM host: these timings are not x86 numbers"; fi
} >"$OUT/env.txt"

i=1
while [ "$i" -le "$ROUNDS" ]; do
  before=$(loadavg)
  "$OUT/slh_time" "$SIGS" "$K" >"$OUT/round$i.csv" || die 1 "slh_time failed in round $i"
  echo "round $i/$ROUNDS  load $before -> $(loadavg)" | tee -a "$OUT/env.txt" >&2
  i=$((i + 1))
done

# Per record: median over rounds of slh_min, schnorr_min and 50 * slh_min / schnorr_min.
awk -F, -v weight="$WEIGHT" '
function sortv(a, m,   i, j, t) {
  for (i = 2; i <= m; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t }
}
function med(a, m) { sortv(a, m); return m % 2 ? a[(m + 1) / 2] : (a[m / 2] + a[m / 2 + 1]) / 2 }
function col(id, c, m,   r, a) { for (r = 1; r <= m; r++) a[r] = v[id, r, c]; return med(a, m) }
function rng(id, m,   r, a) { for (r = 1; r <= m; r++) a[r] = v[id, r, 3]; sortv(a, m); return sprintf("[%.1f..%.1f]", a[1], a[m]) }
FNR == 1 { next }
FILENAME ~ /sigs\.csv$/ { label[$1] = $2; comp[$1] = $7; ids[++n] = $1; next }
{
  r = ++cnt[$1]
  if ($2 != 1) bad[$1] = 1
  v[$1, r, 1] = $3; v[$1, r, 2] = $5; v[$1, r, 3] = 50 * $3 / $5
}
END {
  printf "%-3s %-10s %12s %10s %11s %11s %-17s %8s  %s\n", "id", "label", "compressions",
    "verify_us", "schnorr_us", "fair_weight", "[min..max]", "vs_" weight, "ok"
  for (k = 1; k <= n; k++) {
    id = ids[k]; m = cnt[id]
    if (!m) { printf "%-3s %-10s missing from the timer output\n", id, label[id]; fail = 1; continue }
    fw[id] = col(id, 3, m)
    printf "%-3s %-10s %12s %10.2f %11.4f %11.1f %-17s %+7.1f%%  %s\n", id, label[id], comp[id],
      col(id, 1, m), col(id, 2, m), fw[id], rng(id, m), 100 * (fw[id] / weight - 1), bad[id] ? "NO" : "1"
    if (bad[id]) fail = 1
    if (k > 1 && (top == "" || comp[id] + 0 > comp[top] + 0)) top = id
  }
  if (top != "") printf "\n%s / %s fair weight: %.3f\n", label[top], label[ids[1]], fw[top] / fw[ids[1]]
  if (fail) { print "FAIL: a signature did not verify or is missing; see the round*.csv files"; exit 1 }
}' "$KIT/sigs.csv" "$OUT"/round*.csv >"$OUT/table.txt" || status=$?

cat "$OUT/env.txt" "$OUT/table.txt" >"$OUT/summary.txt"
cat "$OUT/summary.txt"
echo "saved in $OUT" >&2
exit "${status:-0}"
