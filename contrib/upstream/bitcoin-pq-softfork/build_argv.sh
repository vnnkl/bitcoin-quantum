#!/usr/bin/env bash
# Dry-run the prototype's scripts/build.sh with every external command replaced by a shim that
# records its argv, as if on the given OS and CPU. Prints the recorded commands, one per line.
# Usage: build_argv.sh <build.sh> <uname -s> <uname -m>      e.g. build_argv.sh scripts/build.sh Linux x86_64
# The fake tree already has bitcoin/, liboqs/ and bips-ref/, so nothing is cloned or patched;
# dpkg (Linux only) and brew report every package installed. Only the commands' arguments are compared, nothing runs.
set -euo pipefail
SCRIPT="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
OS="$2"; ARCH="$3"
T="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/build_argv.XXXXXX")" && pwd)"
mkdir -p "$T/scripts" "$T/shims" "$T/bitcoin/src/script" "$T/liboqs" \
  "$T/bips-ref/bip-0360/ref-impl/common/tests/data"
cp "$SCRIPT" "$T/scripts/build.sh"
echo 0000000000000000000000000000000000000000 > "$T/BIPS_PIN.txt"
touch "$T/bitcoin/src/script/pqsig.cpp" "$T/bips-ref/bip-0360/ref-impl/common/tests/data/p2mr_construction.json"
LOG="$T/argv.log"
TOOLS=(cmake ninja git sudo apt-get brew)
[ "$OS" = Darwin ] || TOOLS+=(dpkg)   # dpkg exists on Debian/Ubuntu only
for c in "${TOOLS[@]}"; do
  printf '#!/bin/sh\nprintf "%%s" "%s" >> "%s"\nfor a in "$@"; do printf " %%s" "$a" >> "%s"; done\necho >> "%s"\n' \
    "$c" "$LOG" "$LOG" "$LOG" > "$T/shims/$c"
done
printf '#!/bin/sh\ncase "$1" in -m) echo %s ;; -s|"") echo %s ;; *) exec /usr/bin/uname "$@" ;; esac\n' "$ARCH" "$OS" > "$T/shims/uname"
chmod +x "$T/shims"/*
PATH="$T/shims:$PATH" bash "$T/scripts/build.sh" >/dev/null 2>&1
sed "s|$T|<root>|g" "$LOG"
