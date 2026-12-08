#!/usr/bin/env bash
# Run the prototype's scripts/build.sh and test set with a patch series applied, inside a
# Debian 13 (trixie) container: the author's OS and compiler (GCC 14).
#
# Usage: verify_linux.sh <run-name> [patch...]
#   PLATFORM=linux/arm64 (default) runs natively on Apple silicon under OrbStack;
#   PLATFORM=linux/amd64 is the author's architecture, emulated there by Rosetta. Emulation
#   slows the run but does not change any result it records (no timings are recorded).
# The container gets 8 CPUs and ninja is capped at JOBS (default 8). Logs go to evidence/<run-name>/.
set -uo pipefail

NAME="${1:?run name}"; shift
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
MAIN="${BQ_MAIN:-$(git -C "$REPO" worktree list --porcelain | sed -n '1s/^worktree //p')}"
VENDOR="${VENDOR_DIR:-$MAIN/vendor}"
SCRATCH="${SCRATCH:-$REPO/build/upstream/runs}"
JOBS="${JOBS:-8}"
IMAGE="${IMAGE:-debian:trixie}"
PLATFORM="${PLATFORM:-linux/arm64}"
PROTO_COMMIT=486de726b3e60d3f075b860e0c6fe84af09d02df
CORE_COMMIT=f0de87f040621468b956f01f526a43a010310501
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183

RUN="$SCRATCH/$NAME"
OUT="$HERE/evidence/$NAME"
[ ! -e "$RUN" ] || { echo "$RUN exists; pick a new run name" >&2; exit 64; }
mkdir -p "$RUN" "$OUT"
PATCHES=()
for p in "$@"; do PATCHES+=("$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"); done
set -- ${PATCHES[@]+"${PATCHES[@]}"}

# Sources only: the prototype at its pin plus the series, and the Core and liboqs checkouts
# build.sh would clone. Everything is built inside the container.
P="$RUN/bitcoin-pq-softfork"
git clone -q --no-local "$VENDOR/bitcoin-pq-softfork" "$P"
git -C "$P" checkout -q -b verify "$PROTO_COMMIT"
[ $# -eq 0 ] || git -C "$P" am -q "$@" || exit 1
git clone -q --no-local "$VENDOR/bitcoin" "$P/bitcoin" && git -C "$P/bitcoin" checkout -q "$CORE_COMMIT"
git clone -q --no-local "$VENDOR/liboqs" "$P/liboqs" && git -C "$P/liboqs" checkout -q "$LIBOQS_COMMIT"
{
  echo "image $IMAGE ($PLATFORM)"
  echo "jobs $JOBS"
  echo "prototype_base $PROTO_COMMIT"
  echo "series:"; git -C "$P" log --format='  %h %s' "$PROTO_COMMIT..HEAD"
  echo "patches_sha256:"; for p in "$@"; do echo "  $(shasum -a 256 "$p" | cut -d' ' -f1) $(basename "$p")"; done
} > "$OUT/environment.txt"

docker run --rm --platform "$PLATFORM" --cpus="$JOBS" -v "$P:/src:ro" -v "$OUT:/out" -e JOBS="$JOBS" "$IMAGE" bash -c '
set -uo pipefail
status=/out/status.tsv; printf "step\texit\tcommand\n" > $status
step() { local n="$1"; shift; "$@" > /out/$n.log 2>&1; local c=$?; printf "%s\t%s\t%s\n" "$n" "$c" "$*" >> $status; return $c; }
# Container prep, not part of build.sh: a fresh image has no package lists, sudo, git or python3.
step container_prep bash -c "apt-get update && apt-get install -y --no-install-recommends sudo git ca-certificates python3"
printf "#!/bin/sh\nexec /usr/bin/ninja -j%s \"\$@\"\n" "$JOBS" > /usr/local/bin/ninja && chmod +x /usr/local/bin/ninja
cp -r /src /work
{ uname -srm; . /etc/os-release; echo "$PRETTY_NAME"; } >> /out/environment.txt
if step build bash /work/scripts/build.sh; then
  g++ --version | head -1 >> /out/environment.txt
  B=/work/bitcoin/build-pq
  grep -E "^#define OQS_(ENABLE_SIG_[a-z0-9_]+_(aarch64|avx2|x86_64)|USE_[A-Z0-9_]+_INSTRUCTIONS|DIST_BUILD)" \
    /work/oqs-install-portable/include/oqs/oqsconfig.h > /out/oqsconfig_cpu_defines.txt
  step unit $B/bin/test_bitcoin --run_test=p2mr_pq_tests,versionbits_tests,script_tests,transaction_tests,sighash_tests,script_standard_tests,txvalidationcache_tests --log_level=test_suite
  step functional python3 $B/test/functional/test_runner.py --jobs=4 feature_p2mr_pq.py feature_taproot.py feature_block.py feature_segwit.py rpc_blockchain.py mining_basic.py mempool_accept.py feature_versionbits_warning.py
  step bip360_vectors python3 /work/tools/check_bip360_vectors.py
  if [ -f /work/tools/tx_weights.py ]; then
    step tx_weights python3 /work/tools/tx_weights.py --configfile=$B/test/config.ini
    cp /work/test-vectors/tx_weights.json /work/test-vectors/tx_weights_output.txt /out/
  fi
fi
cat $status
'
for f in "$OUT"/*; do
  sed -i.bak -e "s|$RUN|<run>|g" -e "s|$REPO/|./|g" -e "s|$MAIN/|./|g" -e "s|$HOME|~|g" "$f" && rm -f "$f.bak"
done
cat "$OUT/status.tsv"
awk -F'\t' 'NR>1 && $2!=0 {bad=1} END {exit bad}' "$OUT/status.tsv"
