# Patches for DarkincStudio/bitcoin-pq-softfork

Three patches against
[DarkincStudio/bitcoin-pq-softfork](https://github.com/DarkincStudio/bitcoin-pq-softfork) at
`486de72`, for the author to review as diffs. None of them has been sent or opened upstream.
They come from `git format-patch` and apply with `git am`.

| patch | what it does | diffstat |
|---|---|---|
| [`0001`](0001-R19-build-and-test-on-arm64-and-macOS.patch) R19 | arm64 and macOS build: aarch64 liboqs flags, Homebrew instead of apt on macOS, `liboqs.dylib` lookup, a guard message that names the arm64 flags | 5 files, +117 −15 |
| [`0002`](0002-Add-tools-tx_weights.py-1-input-and-2-input-spend-we.patch) | `tools/tx_weights.py`: 1-in and 2-in weights per scheme, with serialized transactions, prevouts and commits, plus its recorded output | 4 files, +362 −1 |
| [`0003`](0003-R3-raise-the-SLH-DSA-SHA2-128s-validation-weight-fro.patch) R3 | SLH-DSA-SHA2-128s validation weight 1100 → 1700 | 3 files, +61 −7 |

## What each patch changes

**0001 (R19).** The prototype ships its Core changes as `patches/0001–0005` against v32.1. A Core
change therefore arrives as a new series file, `patches/0006`, made with `git format-patch` from
v32.1 plus his five patches. No hunk was edited by hand.

- `scripts/build.sh`: when `uname -m` is `arm64` or `aarch64`, the consensus liboqs build also gets
  `-DOQS_ENABLE_SIG_{ml_dsa_44,falcon_padded_512}_aarch64=OFF` and
  `-DOQS_USE_ARM_{NEON,SHA2,AES,SHA3}_INSTRUCTIONS=OFF`. This is the ARM subset of the strict set in
  our `scripts/build_deps.sh`. On x86_64 the recorded command lines are byte-identical to the
  original (see below). The apt step runs only where `dpkg` exists. macOS installs missing
  Homebrew packages instead, and any other OS prints what to install.
- `LIBOQS_PIN.txt` lists the arm64 flags.
- `patches/0006`: the `pqsig.cpp` guard rejects exactly the same macros as before. It is split by
  cause, so an arm64 build with the aarch64 backends is told which six flags to set. The old message
  named `-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic`, which that build already sets. The
  functional framework's default liboqs path ends in `liboqs.dylib` on macOS, so `PQ_LIBOQS` is no
  longer needed there.
- README and the R19 paragraph in `docs/BIP-DRAFT.md`: macOS arm64 is now tested. R19 stays open.

**0002 (2-input weights).** This answers the bitcoindev request of 2026-12-07 for 2-input weights
with serialized transactions, prevouts and commits. It adapts our `tests/functional/pq_tx_weights.py`
into a tool in his `tools/`, next to `check_bip360_vectors.py` and `gen_test_vectors.py`, and it
imports Core's test framework the same way they do. It lives in `tools/` and not in
`feature_p2mr_pq.py` for two reasons: it needs no change to the Core series, so the author can take
it without 0001, and his recorded outputs already live in `test-vectors/`. Each spend must pass
`testmempoolaccept` and be mined. The tool writes `test-vectors/tx_weights.json` and
`tx_weights_output.txt`, and the patch includes both. They were recorded from 486de72 plus 0002
alone, on the author's platform (Debian 13 x86_64, GCC 14, emulated under Rosetta, see
[`evidence/s2-linux-amd64`](evidence/s2-linux-amd64/)), so the recorded patch list is his 0001–0005:

| spend | 1-in WU | 2-in WU | each extra input |
|---|---|---|---|
| P2TR key path | 444 | 674 | 230 |
| ML-DSA-44 | 4155 | 8096 | 3941 |
| SLH-DSA-SHA2-128s | 8307 | 16400 | 8093 |
| Falcon-512 | 1986 | 3758 | 1772 |

The recorded `prototype_commit` is the 0002 commit as applied in that run, before the outputs were
added to it. The macOS runs below reran the tool with 0001 applied too, and every weight came out the
same. Txids differ between runs because PQ signatures are randomised.

**0003 (R3).** `patches/0007` sets `WEIGHT_SLHDSA_SHA2_128S = 1700` in `pqsig.h`, and the patch
updates the two tables in `docs/BIP-DRAFT.md`, the reason, the R3 paragraph and the README summary.
The 1700 comes from the 3894-compression worst case on arm64 (fair weight 1693.6), see
[`docs/FINDINGS-2026-12-07-arm64.md`](../../../docs/FINDINGS-2026-12-07-arm64.md) section 6.
Blockstream's SHRINCS parameter report gives the same worst case, 3,893. No test pins the value.

The number is provisional, and the case for raising the weight at all is weaker than it looked on
2026-12-07: measured against different Schnorr signatures, not one repeated, the ground signature
is at about 1045-1104 on the M5 and under 1100 on the x86 CPUs tried (section 6 of that note). 1100
holds with almost no margin; 1700 is what removes the dependence on how hard grinding is. 1700 covers
the worst case on macOS. Under Linux and GCC on the same
chip it would need about 1800-1830 (inferred,
[`NOTE.md`](../../../results/aarch64-apple-m5-max-orbstack-linux/NOTE.md)). The patch shows the
mechanics and that honest spends still fit; the value should come from the slowest platform
measured.
Honest spends still fit the budget: under R1 each SLH-DSA check needs its own 7856-byte signature,
which adds about 7860 units to the input's budget, against a charge of 1700. Two checks in the
1+2+3 run exercise this at 1700:

- `feature_p2mr_pq.py` spends SLH-DSA with a single signature, and checks it twice in one input
  with two copies of the signature (3400 charged). Its 2-of-3 hybrid leaf is spent with ML-DSA and
  Falcon, so it charges no SLH-DSA weight;
- `tools/tx_weights.py` spends a 2-input SLH-DSA transaction, which passes `testmempoolaccept` and
  is mined.

The commit message and the docs link to our findings on GitHub. That link works only once this
repository is public.

## Applying

From his repository root at `486de72`: `git am 0001-*.patch 0002-*.patch 0003-*.patch`. Each
patch also applies alone, and in any order. All eight combinations were checked with `git am`
([`evidence/independence.txt`](evidence/independence.txt), made by `check_independence.sh`). His Core series also applies as
0001–0005 plus 0006, plus 0007, or plus both. So he can take 0001 and 0002 without 0003.

Left for the author: his README layout line, `build.sh` comment and `PROGRESS.md` still say
"0001–0005". Bumping those lines in both 0001 and 0003 would make the two patches conflict.

## Verification

`verify_series.sh <run> <patch...>` makes a fresh clone of his repo at `486de72` and applies the
series with `git am`. It then runs his `scripts/build.sh` unmodified on macOS arm64 (Apple clang
21), followed by his test set:

- `test_bitcoin` for `p2mr_pq_tests` plus the six suites in his `run_tests.sh`;
- his eight functional tests through `test_runner.py --jobs=4`, without `PQ_LIBOQS`;
- `tools/check_bip360_vectors.py`;
- `tools/tx_weights.py`, when the series includes 0002.

There are three deviations from his flow. The opt-in `PQ_BENCH` timing benchmark was not run.
`bitcoin/` and `liboqs/` were cloned from local mirrors at the same commits (v32.1 `f0de87f`,
liboqs 0.16.0 `5a1a854`) instead of from GitHub, while `bips-ref/` was fetched by `build.sh` as
usual. Ninja is capped at 8 jobs by a PATH shim.

| run | series | build | unit | functional | BIP-360 vectors | tx weights |
|---|---|---|---|---|---|---|
| [`unpatched-as-is`](evidence/unpatched-as-is/) | none (its `apply_series` row is an empty `git am`) | **fails**: exit 127 at `sudo apt-get` (no apt on macOS) | – | – | – | – |
| [`unpatched-bypass-apt`](evidence/unpatched-bypass-apt/) | none, dpkg shim reports deps installed | **fails** at `pqsig.cpp:29`, guard `#error` | – | – | – | – |
| [`s1`](evidence/s1/) | 0001 | pass | pass | 10/10 pass | 13 pass, 3 skipped | – |
| [`s12`](evidence/s12/) | 0001+0002 | pass | pass | 10/10 pass | 13 pass, 3 skipped | pass, table above |
| [`s123`](evidence/s123/) | 0001+0002+0003 | pass | pass | 10/10 pass | 13 pass, 3 skipped | pass, same weights at SLH-DSA 1700 |

"10/10" counts the functional runs: eight tests, with `feature_segwit.py` and `rpc_blockchain.py`
over both P2P transports. `environment.txt` in each run records the sha256 of every patch it
applied, and they match the files here.

Each run directory has `status.tsv` (exit code per step), a full log per step, `environment.txt`
(series, patch sha256, commits, compiler) and `oqsconfig_cpu_defines.txt`. The last file lists every
CPU-specific define in the installed consensus `oqsconfig.h`. Unpatched, it has the aarch64 ML-DSA
and Falcon backends plus `OQS_USE_ARM_{AES,SHA2,NEON}`. With 0001 it is empty.

**arm64 guard message.** In [`evidence/guard_message.txt`](evidence/guard_message.txt), the patched
`pqsig.cpp` is compiled against the liboqs from the unpatched build and fails with the new message
naming the six flags. Against the liboqs from the patched build, it compiles.

**x86_64 is unchanged.** `build_argv.sh` dry-runs a `build.sh` with every external command replaced
by a recorder. [`evidence/build_argv/`](evidence/build_argv/) has the recorded commands for the
original and the patched script as Linux x86_64, Linux aarch64 and macOS arm64:

- Linux x86_64: identical, every cmake, ninja and dpkg call byte for byte;
- Linux aarch64: only the consensus liboqs cmake line differs, gaining the six flags;
- macOS arm64: `sudo apt-get install …` becomes `brew list --versions …`, plus the six flags.

**Linux arm64, GCC 14.** `verify_linux.sh` runs the same steps in a `debian:trixie`
linux/arm64 container under OrbStack: the author's OS and compiler (GCC 14.2), on arm64. The
container was capped at 8 CPUs. For 0001 alone ([`evidence/linux-arm64/`](evidence/linux-arm64/)),
his `build.sh` installed the deps itself through `sudo apt-get`, then built, and everything passed:
unit, 10/10 functional and 13 BIP-360 vectors. Its `oqsconfig_cpu_defines.txt` is empty too. The
only container prep was `apt-get update` and installing `sudo git ca-certificates python3`, which a
fresh image lacks. The unpatched build was not repeated on Linux.

**Linux x86_64, GCC 14: 0002 alone.** `PLATFORM=linux/amd64 verify_linux.sh` runs the same steps on
the author's architecture, emulated by Rosetta under OrbStack. Emulation slows the run but changes
no recorded value, since nothing here records a timing. With 0002 alone
([`evidence/s2-linux-amd64/`](evidence/s2-linux-amd64/)) his unmodified `build.sh` built, and
everything passed: unit, 10/10 functional, 13 BIP-360 vectors and `tools/tx_weights.py`. That run
produced the `tx_weights.json` and `tx_weights_output.txt` recorded in 0002.

Logs have paths rewritten: `<run>` is the scratch clone, `./` is this repository and `~` is the home
directory.
