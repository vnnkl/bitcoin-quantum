#!/usr/bin/env bash
# Build everything, then run the Linux benches in two sets, as on the other platforms:
#   verify.jsonl, SUMMARY.md          PQ verify vs Schnorr (bench_verify.py, summarize.py)
#   slh_ground_kit/run1/              the five signatures of contrib/slh-ground-sigs
#   p521.jsonl, p521.md               P-521 vs Schnorr (bench_p521.py), with the SHA256 cost per
#                                     compression measured by the kit in the same set
#   iso.jsonl, iso.md                 SQIsign vs Schnorr (bench_iso.py)
# The second set writes verify_rerun.jsonl, SUMMARY_rerun.md, slh_ground_kit/run2, p521_rerun.* and
# iso_rerun.*.
#
# Env: RUNS (runs per bench and set, default 7), HOST_ID (default: detected host_id plus
# HOST_SUFFIX), RESULTS_DIR (default results/<HOST_ID>), JOBS (default 8), BENCHES (default
# "pq iso": pq is the verify bench, the SLH kit and P-521, which uses the kit's SHA256 cost).
# A summarize.py VIOLATION is a result, not a failure: its exit code is recorded in verdicts.txt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUNS="${RUNS:-7}"
export JOBS="${JOBS:-8}"
detected="$(python3 -c 'import sys; sys.path.insert(0, "scripts"); import bench_verify; print(bench_verify.host_id())')"
HOST_ID="${HOST_ID:-$detected${HOST_SUFFIX:-}}"
OUT="${RESULTS_DIR:-results/$HOST_ID}"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
P521_DIR="${P521_DIR:-$BUILD_DIR/p521}"
ISO_DIR="${ISO_DIR:-$BUILD_DIR/iso}"
BENCHES="${BENCHES:-pq iso}"
export BUILD_DIR P521_DIR ISO_DIR

wants() { case " $BENCHES " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

log() { printf '[ci_bench] %s\n' "$*"; }

# Fair weight per compression of the heaviest ground signature (ground_L2, 2634 compressions),
# against parse + verify (checksig_weight, column 10) like the P-521 bench's own fair costs.
sha_units() { # table.txt
  awk '$2 == "ground_L2" { printf "%.4f %s %s\n", $10 / $3, $10, $3 }' "$1"
}

run_set() { # suffix kit_run
  if wants pq; then run_pq "$@"; fi
  if wants iso; then
    log "set $2: SQIsign bench"
    python3 scripts/bench_iso.py --runs "$RUNS" --host-id "$HOST_ID" --out "$OUT/iso$1.jsonl"
  fi
}

run_pq() { # suffix kit_run
  local sfx="$1" kit="$OUT/slh_ground_kit/$2" code=0 units fw comp
  log "set $2: verify bench"
  python3 scripts/bench_verify.py --runs "$RUNS" --host-id "$HOST_ID" --out "$OUT/verify$sfx.jsonl"
  python3 scripts/summarize.py "$OUT/verify$sfx.jsonl" >"$OUT/SUMMARY$sfx.md" || code=$?
  [ "$code" -le 2 ] || { cat "$OUT/SUMMARY$sfx.md"; exit "$code"; }
  echo "verify$sfx.jsonl summarize.py exit $code" >>"$OUT/verdicts.txt"

  log "set $2: SLH-DSA ground signatures"
  OUT_DIR="$kit" ROUNDS="$RUNS" contrib/slh-ground-sigs/run.sh "$BUILD_DIR/oqs-install-strict" "$BUILD_DIR/secp"
  read -r units fw comp <<<"$(sha_units "$kit/table.txt")"
  [ -n "$units" ] || { echo "no ground_L2 row in $kit/table.txt" >&2; exit 1; }

  local curve
  for curve in p521 p384 secp384k1; do
    log "set $2: $curve bench"
    python3 scripts/bench_p521.py --curve "$curve" --runs "$RUNS" --host-id "$HOST_ID" \
      --out "$OUT/$curve$sfx.jsonl" \
      --sha-units "$units" --sha-units-source "$HOST_ID slh_ground_kit/$2 ground_L2: $fw / $comp compressions"
  done
}

main() {
  log "host_id $HOST_ID, results in $OUT"
  mkdir -p "$OUT"
  if wants pq; then
    scripts/build_deps.sh
    scripts/build_p521.sh
    rm -f "$OUT/verdicts.txt"
    # How much one fixed, repeated signature flatters the BIP-340 baseline on this CPU.
    log "BIP-340 baseline: one fixed signature against pools of different ones"
    for _ in 1 2 3; do "$P521_DIR/bin/schnorr_pool_bench" 2001; done | tee "$OUT/schnorr_pool.txt"
    # The same question for the other side of the ratio: 256 random SLH-DSA signatures, each
    # verified 21 times in a row and then all in turn.
    log "SLH-DSA: one repeated signature against different ones in turn"
    OUT_DIR="$BUILD_DIR/slh" DEPS_DIR="$BUILD_DIR" scripts/build_slh_tools.sh >/dev/null
    "$BUILD_DIR/slh/slhx" gen 5000 256 "$BUILD_DIR/slh/pool_recs.bin" >/dev/null
    for _ in 1 2 3; do "$BUILD_DIR/slh/slh_pool" "$BUILD_DIR/slh/pool_recs.bin" 21; done | tee "$OUT/slh_pool.txt"
    # The unit tests run before anything is built, so the OpenSSL differential test of
    # tools/p521/fast would be skipped there; run it here, on this CPU, and keep its output.
    if [ -x "$P521_DIR/bin/test_p521_fast" ]; then
      log "differential test of tools/p521/fast against OpenSSL"
      "$P521_DIR/bin/test_p521_fast" | tee "$OUT/test_p521_fast.txt"
    fi
    if [ -x "$P521_DIR/bin/test_p521_fast-x86" ]; then
      log "differential test of tools/p521/fast (fast-x86) against OpenSSL"
      "$P521_DIR/bin/test_p521_fast-x86" | tee "$OUT/test_p521_fast-x86.txt"
    fi
    if [ -x "$P521_DIR/bin/test_p384_fast" ]; then
      log "differential test of tools/p384/fast against OpenSSL"
      "$P521_DIR/bin/test_p384_fast" | tee "$OUT/test_p384_fast.txt"
    fi
    if [ -x "$P521_DIR/bin/p384_pool_bench" ]; then
      log "tools/p384/fast and BIP-340: one fixed signature against pools of different ones"
      for _ in 1 2 3; do "$P521_DIR/bin/p384_pool_bench" 1001; done | tee "$OUT/p384_pool.txt"
    fi
    cp "$BUILD_DIR/manifest.json" "$OUT/manifest.json"
    cp "$P521_DIR/manifest.json" "$OUT/p521_manifest.json"
  fi
  if wants iso; then
    # libsecp256k1 only; build_deps.sh fetches the pinned Core tree it comes from.
    wants pq || { scripts/build_deps.sh && P521_IMPLS="" scripts/build_p521.sh; }
    scripts/build_iso.sh
    cp "$ISO_DIR/manifest.json" "$OUT/iso_manifest.json"
  fi
  run_set "" run1
  run_set "_rerun" run2
  if wants pq; then
    rm -f "$OUT"/slh_ground_kit/run*/slh_time
    # The kit records library paths; keep them repo-relative so the results stay publishable.
    sed -i.bak -e "s#$ROOT/#./#g" -e "s#$HOME/#~/#g" "$OUT"/slh_ground_kit/run*/{env,summary}.txt
    rm -f "$OUT"/slh_ground_kit/run*/*.bak
  fi
  # Tell later workflow steps which directory this run wrote; results/ may hold other runners' too.
  if [ -n "${GITHUB_ENV:-}" ]; then echo "RESULTS=$OUT" >>"$GITHUB_ENV"; fi
  log "done: $OUT"
}

main "$@"
