#!/usr/bin/env bash
# Build everything, then run the three Linux benches in two sets, as on the other platforms:
#   verify.jsonl, SUMMARY.md          PQ verify vs Schnorr (bench_verify.py, summarize.py)
#   slh_ground_kit/run1/              the five signatures of contrib/slh-ground-sigs
#   p521.jsonl, p521.md               P-521 vs Schnorr (bench_p521.py), with the SHA256 cost per
#                                     compression measured by the kit in the same set
# The second set writes verify_rerun.jsonl, SUMMARY_rerun.md, slh_ground_kit/run2 and p521_rerun.*.
#
# Env: RUNS (runs per bench and set, default 7), HOST_ID (default: detected host_id plus
# HOST_SUFFIX), RESULTS_DIR (default results/<HOST_ID>), JOBS (default 8).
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
export BUILD_DIR P521_DIR

log() { printf '[ci_bench] %s\n' "$*"; }

# Fair weight per compression of the heaviest ground signature (ground_L2, 2634 compressions).
sha_units() { # table.txt
  awk '$2 == "ground_L2" { printf "%.4f %s %s\n", $6 / $3, $6, $3 }' "$1"
}

run_set() { # suffix kit_run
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

  log "set $2: P-521 bench"
  python3 scripts/bench_p521.py --runs "$RUNS" --host-id "$HOST_ID" --out "$OUT/p521$sfx.jsonl" \
    --sha-units "$units" --sha-units-source "$HOST_ID slh_ground_kit/$2 ground_L2: $fw / $comp compressions"
}

main() {
  log "host_id $HOST_ID, results in $OUT"
  scripts/build_deps.sh
  scripts/build_p521.sh
  mkdir -p "$OUT"
  rm -f "$OUT/verdicts.txt"
  cp "$BUILD_DIR/manifest.json" "$OUT/manifest.json"
  cp "$P521_DIR/manifest.json" "$OUT/p521_manifest.json"
  run_set "" run1
  run_set "_rerun" run2
  rm -f "$OUT"/slh_ground_kit/run*/slh_time
  # The kit records library paths; keep them repo-relative so the results stay publishable.
  sed -i.bak -e "s#$ROOT/#./#g" -e "s#$HOME/#~/#g" "$OUT"/slh_ground_kit/run*/{env,summary}.txt
  rm -f "$OUT"/slh_ground_kit/run*/*.bak
  log "done: $OUT"
}

main "$@"
