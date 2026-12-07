#!/usr/bin/env bash
# The campaign behind results/<host_id>/fuzz.md, as runnable phases. Every phase uses at most
# 8 cores at once (one libFuzzer fork job per core). Run in tmux; each phase blocks until done.
#
#   scripts/fuzz_campaign.sh smoke   # 5 min seeded vs unseeded per PQ target, 1 min per Core target
#   scripts/fuzz_campaign.sh long    # LONG_SECONDS (default 2 h) across PQ and Core script targets
#   scripts/fuzz_campaign.sh leaks   # LEAK_SECONDS (default 15 min) per PQ target with leak checking
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/scripts/fuzz_run.sh"

# target -> max_len: room for an SLH-DSA signature plus leaf script (p2mr_script) or a
# two-input transaction (script_flags); libFuzzer's default 4096 would cut valid seeds.
max_len() {
  case "$1" in
    pqsig_verify) echo 10000 ;; p2mr_script) echo 20000 ;; script_flags) echo 30000 ;;
    pqsig_malleate) echo 512 ;; *) echo 4096 ;;
  esac
}
PQ_TARGETS=(pqsig_verify pqsig_malleate p2mr_script script_flags)
CORE_TARGETS=(script script_interpreter signature_checker script_sigcache eval_script)

smoke() {
  local t
  for t in pqsig_verify p2mr_script script_flags; do
    "$RUN" "$t" smoke 300 1 "$(max_len "$t")" > /dev/null &
    CORPUS_TAG=noseed NO_SEEDS=1 "$RUN" "$t" smoke-noseed 300 1 "$(max_len "$t")" > /dev/null &
  done
  "$RUN" pqsig_malleate smoke 300 1 "$(max_len pqsig_malleate)" > /dev/null &
  ( for t in "${CORE_TARGETS[@]}"; do "$RUN" "$t" smoke 60 1 "$(max_len "$t")" > /dev/null; done ) &
  wait
}

# 8 cores: 2 each for the three seeded PQ targets with expensive inputs, 1 for the oracle
# target, and 1 shared in turn by the Core script targets.
long() {
  local secs="${LONG_SECONDS:-7200}" t
  "$RUN" pqsig_verify long "$secs" 2 "$(max_len pqsig_verify)" > /dev/null &
  "$RUN" p2mr_script long "$secs" 2 "$(max_len p2mr_script)" > /dev/null &
  "$RUN" script_flags long "$secs" 2 "$(max_len script_flags)" > /dev/null &
  "$RUN" pqsig_malleate long "$secs" 1 "$(max_len pqsig_malleate)" > /dev/null &
  ( for t in "${CORE_TARGETS[@]}"; do
      "$RUN" "$t" long "$((secs / ${#CORE_TARGETS[@]}))" 1 "$(max_len "$t")" > /dev/null
    done ) &
  wait
}

# Leak checking (DETECT_LEAKS=1) on the four PQ targets, 4 cores; MSan runs beside it
# (scripts/fuzz_msan_linux.sh ... 1800 4).
leaks() {
  local t
  for t in "${PQ_TARGETS[@]}"; do
    DETECT_LEAKS=1 "$RUN" "$t" leaks "${LEAK_SECONDS:-900}" 1 "$(max_len "$t")" > /dev/null &
  done
  wait
}

case "${1:-}" in
  smoke) smoke ;;
  long) long ;;
  leaks) leaks ;;
  *) echo "usage: $0 smoke|long|leaks" >&2; exit 2 ;;
esac
