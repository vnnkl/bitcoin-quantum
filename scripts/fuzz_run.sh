#!/usr/bin/env bash
# Run one target of the sanitized fuzz binary in libFuzzer fork mode for a fixed time, keeping
# the corpus, crash artifacts, the libFuzzer log, wall time and the load average every minute.
#
# Usage: scripts/fuzz_run.sh <target> <label> <seconds> <fork jobs> <max_len>
#   e.g. scripts/fuzz_run.sh pqsig_verify long 7200 2 10000
# Corpus: $FUZZ_DIR/corpus/<target>[-$CORPUS_TAG] (grows across runs); seeds: $FUZZ_DIR/seeds/<target>
# if present and NO_SEEDS is unset.
# Run record: $FUZZ_DIR/runs/<target>-<label>/ (fuzz.log, artifacts/, load.txt, run.txt).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ_DIR="${FUZZ_DIR:-$ROOT/build/fuzz}"
TARGET="${1:?target}" LABEL="${2:?label}" SECS="${3:?seconds}" JOBS="${4:?fork jobs}" MAXLEN="${5:?max_len}"
BIN="$FUZZ_DIR/core/build-fuzz/bin/fuzz"
CORPUS="$FUZZ_DIR/corpus/$TARGET${CORPUS_TAG:+-$CORPUS_TAG}"   # CORPUS_TAG keeps a separate corpus
SEEDS="$FUZZ_DIR/seeds/$TARGET"
RUN="$FUZZ_DIR/runs/$TARGET-$LABEL"
[ -x "$BIN" ] || { echo "no fuzz binary at $BIN; run scripts/build_fuzz.sh" >&2; exit 1; }
[ -e "$RUN" ] && { echo "$RUN exists; pick another label" >&2; exit 1; }
mkdir -p "$CORPUS" "$RUN/artifacts"
inputs=("$CORPUS")
[ -d "$SEEDS" ] && [ -z "${NO_SEEDS:-}" ] && inputs+=("$SEEDS")

cat "$FUZZ_DIR/core/test/sanitizer_suppressions/ubsan" "$ROOT/tools/fuzz/ubsan_liboqs.supp" > "$RUN/ubsan.supp"
# Leak checking is off by default on macOS; DETECT_LEAKS=1 turns it on. libFuzzer's own RSS
# thread object is never freed and is suppressed.
{ echo "leak:fuzzer::StartRssThread"; cat "$FUZZ_DIR/core/test/sanitizer_suppressions/lsan"; } > "$RUN/lsan.supp"
export LSAN_OPTIONS="suppressions=$RUN/lsan.supp"
export ASAN_OPTIONS="abort_on_error=1:symbolize=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1:detect_leaks=${DETECT_LEAKS:-0}"
export UBSAN_OPTIONS="suppressions=$RUN/ubsan.supp:print_stacktrace=1:halt_on_error=1:report_error_type=1"
export ASAN_SYMBOLIZER_PATH="${ASAN_SYMBOLIZER_PATH:-/opt/homebrew/opt/llvm/bin/llvm-symbolizer}"

( while true; do printf '%s %s\n' "$(date +%s)" "$(sysctl -n vm.loadavg 2>/dev/null || cat /proc/loadavg)" >> "$RUN/load.txt"; sleep 60; done ) &
LOADER=$!
trap 'kill $LOADER 2>/dev/null || true' EXIT

start=$(date +%s)
{
  echo "target $TARGET"; echo "label $LABEL"; echo "seconds $SECS"; echo "fork_jobs $JOBS"; echo "max_len $MAXLEN"
  echo "detect_leaks ${DETECT_LEAKS:-0}"
  echo "binary_sha256 $(shasum -a 256 "$BIN" | cut -d' ' -f1)"
  echo "corpus ${CORPUS#"$ROOT/"}"; echo "seeded $([ -z "${NO_SEEDS:-}" ] && [ -d "$SEEDS" ] && echo yes || echo no)"
  echo "corpus_files_start $(find "$CORPUS" -type f | wc -l | tr -d ' ')"
  echo "start $start"
} > "$RUN/run.txt"
status=0
FUZZ="$TARGET" "$BIN" -fork="$JOBS" -max_total_time="$SECS" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
  -timeout=20 -rss_limit_mb=4096 -max_len="$MAXLEN" -artifact_prefix="$RUN/artifacts/" "${inputs[@]}" \
  > "$RUN/fuzz.log" 2>&1 || status=$?
end=$(date +%s)
{
  echo "end $end"; echo "wall_seconds $((end - start))"; echo "exit $status"
  echo "corpus_files_end $(find "$CORPUS" -type f | wc -l | tr -d ' ')"
  echo "artifacts $(find "$RUN/artifacts" -type f | wc -l | tr -d ' ')"
} >> "$RUN/run.txt"
cat "$RUN/run.txt"
