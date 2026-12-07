# Findings: bitcoin-pq-softfork on macOS arm64 (R19), 2026-12-07

Host: Apple M5 Max (arm64), macOS 27.0.1, Apple clang 21.0.0. Prototype at
`486de72`, applied to Bitcoin Core v32.1 (`f0de87f`), liboqs 0.16.0 (`5a1a854`).
Background load: macOS indexing and backup daemons used about 2 of 18 cores
during the runs. Runs were interleaved so every variant saw the same noise.

## 1. The documented build fails on arm64 (measured)

`scripts/build.sh` passes `-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF` and
`-DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF`, which switch off the x86
variants only. On arm64, liboqs then enables `OQS_ENABLE_SIG_ml_dsa_44_aarch64`,
`OQS_ENABLE_SIG_falcon_padded_512_aarch64` and `OQS_USE_ARM_{NEON,SHA2,AES}`.
The guard in `pqsig.cpp` catches the aarch64 variants and the build stops with:

    error: "pq-softfork: liboqs must be built portable (-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic); see scripts/build.sh"

The guard fails safe, as intended. The flags and the error message only cover
x86. Adding the following builds a liboqs with no CPU-specific code (checked in
`oqsconfig.h` and with `nm`):

    -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF
    -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF  -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF

The guard does not check `OQS_USE_ARM_SHA2_INSTRUCTIONS`. When ARM SHA2 is on,
`sha2_armv8.c` is compiled in. As far as I can tell from the source, none of the
three verify paths reaches it, because SLH-DSA uses its own portable SHA-256 in
`slh_dsa_c/sha2_256.c` (inferred from source, not traced at runtime). Adding it
to the guard would close the gap cheaply.

## 2. Tests pass on arm64 (measured)

With the strict liboqs:

- `test_bitcoin` passes 60 test cases across p2mr_pq, versionbits, script,
  transaction, sighash, script_standard and txvalidationcache.
- `feature_p2mr_pq.py`, `feature_taproot.py`, `feature_block.py`,
  `feature_segwit.py` (v1 and v2), `mining_basic.py`, `mempool_accept.py` and
  `feature_versionbits_warning.py` all pass.

## 3. Assigned weights hold on arm64, with less headroom than on x86 (measured)

Raw verify, standalone `pq_verify_bench`, 7 interleaved runs per variant
(`results/arm64-apple-m5-max-darwin/`). Fair weight = 50 x PQ verify ÷ Schnorr verify.

| scheme | assigned | x86 (author) | arm64 strict, median [min..max] | headroom at max |
|---|---|---|---|---|
| ML-DSA-44 | 150 | 119 | 105 [102..106] | 29% |
| SLH-DSA-SHA2-128s | 1100 | 808 | 965 [907..1009] | 8% |
| Falcon-512 | 100 | 58 | 80 [79..81] | 19% |

In-node worst-case block bench (`PQ_BENCH=1 ... p2mr_pq_worstcase_bench`), 5 runs:

| | verify_us median | worst block, median [min..max] | fair weight range |
|---|---|---|---|
| Taproot (80,000 Schnorr checks) | 14.0 | 1.119 s [1.100..1.142] | |
| ML-DSA-44 | 25.7 | 0.028 s [0.027..0.028] | 91..94 |
| SLH-DSA-SHA2-128s | 232.5 | 0.118 s [0.114..0.120] | 815..841 |
| Falcon-512 | 19.6 | 0.050 s [0.049..0.052] | 69..74 |

Reading:

- No scheme exceeds its assigned weight on this machine. The worst post-quantum
  block validates about 9x faster than the worst Taproot block.
- Measured relative to Schnorr, all three schemes cost more on arm64 than on the
  author's x86 host. SLH-DSA's headroom drops from about 27% to about 8% at the
  worst run. That is the scheme to watch on slower ARM nodes such as a Raspberry
  Pi, which this run did not cover.
- The standalone and in-node fair weights differ (SLH-DSA 965 vs about 830)
  because the in-node Schnorr figure includes per-check interpreter overhead.
  The standalone ratio is the stricter one.

Caveats:

- Limiter not profiled. Single-core hash and NTT work is inferred from the
  code, not measured.
- macOS may schedule a run on an efficiency core. The SLH-DSA spread of about
  11% is the noise floor here.
- An earlier run that overlapped a parallel Core build gave a Falcon low of 69.
  It was discarded and rerun on a quieter machine.

## Rerun

    scripts/build_deps.sh
    python3 scripts/bench_verify.py --runs 7
    python3 scripts/summarize.py results/<host_id>/verify.jsonl

## Not done yet

- The 1-in vs 2-in transaction weights with serialized transactions, prevouts
  and node commit, as hunterinvariants asked for.
- Raspberry Pi or other low-end ARM numbers.
- Sanitizer and libFuzzer runs.
