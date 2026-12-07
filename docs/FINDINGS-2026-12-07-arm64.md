# Findings: bitcoin-pq-softfork on macOS arm64 (R19), 2026-12-07

Host: Apple M5 Max (arm64), macOS 27.0.1, Apple clang 21.0.0. Prototype at
`486de72`, applied to Bitcoin Core v32.1 (`f0de87f`), liboqs 0.16.0 (`5a1a854`).
Build inputs, flags and artifact hashes are in `build/manifest.json`, which
`scripts/build_deps.sh` writes. Raw data is in `results/arm64-apple-m5-max-darwin/`.

This was reviewed by gpt-6.2-sol (Codex). The review and what changed because of
it are in `docs/review-codex-gpt-6.2-sol.md`.

## 1. The documented build fails on arm64

Measured. `scripts/build.sh` passes `-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF` and
`-DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF`. Those switch off the x86
backends only. On arm64, liboqs then enables `OQS_ENABLE_SIG_ml_dsa_44_aarch64`,
`OQS_ENABLE_SIG_falcon_padded_512_aarch64` and `OQS_USE_ARM_{NEON,SHA2,AES}`.
The guard in `pqsig.cpp` rejects the aarch64 backends, and the build stops with:

    error: "pq-softfork: liboqs must be built portable (-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic); see scripts/build.sh"

The guard fails safe. Its message names two options the rejected build already
sets, so it does not tell an ARM user what to change. These flags turn off the
explicit ARM backends, and the guard then accepts the build:

    -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF
    -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF  -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF

They do not make the object code free of ARM-specific instructions. liboqs's
`generic` target still compiles with `-march=armv8-a+crypto`, and the compiler
auto-vectorises some reference code with NEON (seen by the reviewer with
`llvm-objdump`). This is the same situation as SSE2 code on x86-64 and is not a
separate code path. The point of R7 is that no backend is chosen per CPU, and
these flags achieve that.

The guard does not check `OQS_USE_ARM_SHA2_INSTRUCTIONS`, and a strict header
with that macro defined still compiles. It does not matter for these three
schemes. `nm` finds no liboqs common SHA-256 symbol, ARMv8 or C, in either bench
binary. ML-DSA-44 and Falcon-512 hash with SHAKE, and SLH-DSA uses its own
portable SHA-256 (`slh_dsa_c/sha2_256.c`, the only SHA-256 compression symbol
linked). Adding the macro to the guard would be policy hardening, not a fix.

## 2. Core tests on arm64

Measured. `scripts/run_core_tests.sh` saves the commands, full logs, exit
statuses and a hash of the patched tree in `results/.../core-tests/`.

- `test_bitcoin` ran 60 test cases in p2mr_pq, versionbits, script, transaction,
  sighash, script_standard and txvalidationcache: exit 0, "No errors detected".
  One of the 60, `p2mr_pq_worstcase_bench`, is opt-in and checks nothing unless
  `PQ_BENCH=1` is set.
- Functional: `feature_p2mr_pq.py`, `feature_taproot.py`, `feature_block.py`,
  `feature_segwit.py` (both P2P transport variants, v1 and v2), `mining_basic.py`,
  `mempool_accept.py` and `feature_versionbits_warning.py` all pass, exit 0.

## 3. Verify cost relative to Schnorr

Measured with the prototype's own `tools/pq_verify_bench.cpp`, unchanged, linked
against strict liboqs. Seven runs, with variant order alternating per run. Fair
weight = 50 × PQ verify time ÷ Schnorr verify time. It is recomputed from the
logged timings, and the summarizer marks a run inconclusive when rounding
straddles the threshold.

| scheme | assigned | x86, author's range | arm64, median [min..max] | headroom at max, x86 → arm64 |
|---|---|---|---|---|
| ML-DSA-44 | 150 | 102–125 | 105.3 [102.4..107.3] | 17% → 28% |
| SLH-DSA-SHA2-128s | 1100 | 755–890 | 967.3 [940.8..1031.1] | 19% → 6% |
| Falcon-512 | 100 | 52–63 | 80.2 [79.6..82.4] | 37% → 18% |

The x86 ranges are from the author's `docs/BIP-DRAFT.md` (Xeon, one core).

- No run exceeds an assigned weight on this machine.
- These are observations from two machines, not an architecture law. Relative
  to Schnorr, SLH-DSA and Falcon cost more here than on the author's Xeon, and
  ML-DSA costs less.
- The recipe does not explain the difference (`scripts/matched_recipe.sh`, five
  interleaved rounds). Linking Core's own libsecp256k1 build at the author's
  iteration scale 1, instead of our standalone build at scale 2, moves every
  median by less than the run-to-run range. SLH-DSA medians were 944–976 across
  the four combinations.
- SLH-DSA has the least headroom. A slower ARM core, for example a Raspberry Pi,
  was not measured and is the obvious next data point.

Limits of these numbers:

- Each bench process signs one fresh random message-key pair per scheme. SLH-DSA
  verify time depends on the signature's WOTS chains, so its spread (about 9%
  here) mixes input variation with scheduling noise. A fixed shared corpus would
  separate the two. That needs a change to the upstream bench, which this harness
  deliberately runs unmodified.
- The machine was not idle. The load average was 35–75 on 18 cores from
  unrelated containers. Medians matched an earlier run at load 14 to within 1%.
  Maxima moved by up to 2% (SLH-DSA 1009 → 1031). macOS may also run a process
  on an efficiency core.
- The limiter was not profiled. Hash and NTT work on one core is inferred from
  the code.

## 4. The prototype's "worst-case block" estimate

Measured with the prototype's `p2mr_pq_worstcase_bench`, five runs:

| | verify µs, median | estimated block, median [min..max] |
|---|---|---|
| Taproot, 80,000 checks | 14.1 | 1.125 s [1.115..1.143] |
| ML-DSA-44 | 25.8 | 0.028 s [0.027..0.028] |
| SLH-DSA-SHA2-128s | 232.8 | 0.118 s [0.113..0.119] |
| Falcon-512 | 19.6 | 0.050 s [0.050..0.050] |

This is not a full-block validation. The bench times bare Schnorr verification
and multiplies it by 80,000 for Taproot. For each PQ scheme it runs
`VerifyScript` on one input of about 100 kB holding N copies of one signature,
then scales by witness bytes to 4 MWU. The Taproot side excludes interpreter
and sighash work that the PQ side includes. The roughly 9x ratio is therefore
the prototype's witness-scaled estimate on this machine, and it is no bound on
real block validation time.

The in-node fair weights (SLH-DSA 790–833) are lower than the standalone ones
(941–1031) for two reasons. The node's Schnorr timing goes through
`XOnlyPubKey::VerifySchnorr`, which parses the key on every call (14.1 µs vs
12.4 µs). The PQ timing includes script interpreter and sighash work. The two
tools time different things, and neither ratio is the "right" one.

## 5. 1-in vs 2-in transaction weights

See `results/arm64-apple-m5-max-darwin/tx_weights.md`. It contains serialized
transactions, prevouts, scriptPubKeys and commits for every case.

| scheme | 1-in WU | 2-in WU | marginal input |
|---|---|---|---|
| P2TR key path | 444 | 674 | 230 |
| ML-DSA-44 | 4155 | 8096 | 3941 |
| SLH-DSA-SHA2-128s | 8307 | 16400 | 8093 |
| Falcon-512 | 1986 | 3758 | 1772 |

- The P2TR, SLH-DSA and Falcon-512 figures match the author's exactly.
- ML-DSA-44 is 1 WU lower because the author's test spends it with an explicit
  SIGHASH_ALL byte.
- Spent trees are depth 1, with the leaf plus one OP_RETURN sibling. In this
  prototype a single-leaf tree has a 1-byte control block and is anyone-can-spend,
  so it cannot carry a signature.
- PQ signatures are randomized, so txids differ per run while weights do not.

## Rerun

    scripts/build_deps.sh
    python3 scripts/bench_verify.py --runs 7
    python3 scripts/summarize.py results/<host_id>/verify.jsonl
    scripts/matched_recipe.sh 5      # needs the patched Core build
    scripts/run_core_tests.sh build/core-pq build-strict <liboqs.dylib|.so> <out-dir>

## Not done

- Raspberry Pi or other low-end ARM numbers.
- Sanitizer and libFuzzer runs.
- A fixed signature corpus for SLH-DSA timing.
