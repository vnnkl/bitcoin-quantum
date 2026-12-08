#!/usr/bin/env bash
# Apply every subset of the three patches (and one reversed order) with git am onto fresh clones
# of the prototype at its pin, and his Core series plus the new Core patches onto fresh v32.1.
# Usage: check_independence.sh > evidence/independence.txt
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
MAIN="${BQ_MAIN:-$(git -C "$REPO" worktree list --porcelain | sed -n '1s/^worktree //p')}"
VENDOR="${VENDOR_DIR:-$MAIN/vendor}"
mkdir -p "$REPO/build/upstream"
TMP="$(mktemp -d "$REPO/build/upstream/independence.XXXX")"
PROTO_COMMIT=486de726b3e60d3f075b860e0c6fe84af09d02df
CORE_COMMIT=f0de87f040621468b956f01f526a43a010310501
patch_file() { ls "$HERE"/000"$1"-*.patch; }

n=0
try() { # label dir-of-clone files...
  local label="$1" dir="$2"; shift 2
  if git -C "$dir" am -q "$@" >/dev/null 2>&1; then echo "$label: applies"; else echo "$label: FAILS"; fi
}
echo "# git am of the final patch files onto fresh clones at ${PROTO_COMMIT:0:7}, every subset and one reversed order"
for set in "1" "2" "3" "1 2" "1 3" "2 3" "1 2 3" "3 2 1"; do
  n=$((n + 1)); d="$TMP/p$n"
  git clone -q --no-local "$VENDOR/bitcoin-pq-softfork" "$d" && git -C "$d" checkout -q "$PROTO_COMMIT"
  files=(); for i in $set; do files+=("$(patch_file "$i")"); done
  try "$set" "$d" "${files[@]}"
done

# The Core series ships inside the prototype as patches/0001-0005; 0001 adds patches/0006 and
# 0003 adds patches/0007. Take them from a clone with all three applied.
full="$TMP/full"
git clone -q --no-local "$VENDOR/bitcoin-pq-softfork" "$full" && git -C "$full" checkout -q "$PROTO_COMMIT"
git -C "$full" am -q "$(patch_file 1)" "$(patch_file 2)" "$(patch_file 3)" >/dev/null 2>&1 \
  || { echo "the full series does not apply" >&2; exit 1; }
echo "# his Core series on a fresh v32.1 (${CORE_COMMIT:0:7}) clone: 0001-0005 then the new files"
for extra in "0006" "0007" "0006 0007"; do
  n=$((n + 1)); d="$TMP/c$n"
  git clone -q --no-local "$VENDOR/bitcoin" "$d" && git -C "$d" checkout -q "$CORE_COMMIT"
  files=("$full"/patches/000[1-5]-*.patch); for e in $extra; do files+=("$full"/patches/"$e"-*.patch); done
  try "0001-0005 + $extra" "$d" "${files[@]}"
done
