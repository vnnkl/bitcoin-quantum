# Findings: bitcoin-pq-softfork on macOS arm64 (R19), 2026-12-07

Host: Apple M5 Max (arm64), macOS 27.0.1, Apple clang 21.0.0. Prototype at
`486de72`, applied to Bitcoin Core v32.1 (`f0de87f`), liboqs 0.16.0 (`5a1a854`).
Raw data is in `results/arm64-apple-m5-max-darwin/`. Its `manifest.json` is the
copy of the build manifest `scripts/build_deps.sh` wrote: source commits, flags
and artifact hashes. Its sha256 matches `manifest_sha256` in `verify.jsonl`.

Two independent AI reviews (gpt-6.2-sol and Gemini 4 Neon) checked the harness
and an earlier version of this note. Their findings are in `docs/reviews/`, and
the corrections they led to are part of this version.

## 1. The documented build fails on arm64

Measured. `scripts/build.sh` passes `-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF` and
`-DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF`. Those switch off the x86
backends only. On arm64, liboqs then enables `OQS_ENABLE_SIG_ml_dsa_44_aarch64`,
`OQS_ENABLE_SIG_falcon_padded_512_aarch64` and `OQS_USE_ARM_{NEON,SHA2,AES}`.
The guard in `pqsig.cpp` rejects the aarch64 backends, and the build stops with:

    error: "pq-softfork: liboqs must be built portable (-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic); see scripts/build.sh"

The guard fails safe. Its message names two options the rejected build already
sets, and `LIBOQS_PIN.txt` repeats the x86-only flags, so neither tells an ARM
user what to change. On macOS, `scripts/build.sh` stops even earlier at
`dpkg -s` / `apt-get`. The functional test framework looks for `liboqs.so`, so
on macOS it needs `PQ_LIBOQS=<path>/liboqs.dylib`. These flags turn off the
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
linked). The timings agree: native SLH-DSA is no faster than strict (median
237.7 µs vs 240.5 µs). The guard also does not check `OQS_USE_ARM_AES_INSTRUCTIONS`,
`OQS_USE_ARM_NEON_INSTRUCTIONS`, or on x86 `OQS_USE_AES_INSTRUCTIONS`,
`OQS_USE_AVX_INSTRUCTIONS` and `OQS_ENABLE_SHA3_xkcp_low_avx2`. None of the
code they enable is linked by these three verifiers. Adding them to the guard
would be policy hardening, not a fix.

## 2. Core tests on arm64

Measured. `scripts/run_core_tests.sh` saves the commands, full logs, exit
statuses and a hash of the patched tree in `results/.../core-tests/`.

- `test_bitcoin` ran 60 test cases in p2mr_pq, versionbits, script, transaction,
  sighash, script_standard and txvalidationcache: exit 0, "No errors detected".
  One of the 60, `p2mr_pq_worstcase_bench`, is opt-in and checks nothing unless
  `PQ_BENCH=1` is set.
- Functional: `feature_p2mr_pq.py`, `feature_taproot.py`, `feature_block.py`,
  `feature_segwit.py` and `rpc_blockchain.py` (each over both P2P transports,
  `--v1transport` and `--v2transport`), `mining_basic.py`, `mempool_accept.py`
  and `feature_versionbits_warning.py` all pass, exit 0.
- Official BIP-360 construction vectors (`tools/check_bip360_vectors.py`, bips
  pinned at `5fd96e9`): 13 passed, 0 failed, 3 error-only vectors skipped.
- Not run: the full `ctest` suite (154 suites on the author's machine).

## 3. Verify cost relative to Schnorr

Measured with the prototype's own `tools/pq_verify_bench.cpp`, unchanged, linked
against strict liboqs. Seven runs, with variant order alternating per run. Fair
weight = 50 × PQ verify time ÷ Schnorr verify time. It is recomputed from the
logged timings, and the summarizer marks a run inconclusive when rounding
straddles the threshold.

| scheme | assigned | x86, author's range | arm64, median [min..max] | headroom at max, x86 → arm64 |
|---|---|---|---|---|
| ML-DSA-44 | 150 | 102–125 | 104.6 [102.1..107.8] | 17% → 28% |
| SLH-DSA-SHA2-128s | 1100 | 755–890 | 988.6 [951.7..1044.4] | 19% → 5% |
| Falcon-512 | 100 | 52–63 | 81.1 [78.6..83.1] | 37% → 17% |

The x86 ranges are from the author's `docs/BIP-DRAFT.md` (Xeon, one core).

Raw medians, strict build: Schnorr 12.13 µs, ML-DSA-44 25.60 µs, SLH-DSA
240.54 µs, Falcon-512 19.86 µs. The native build (aarch64 backends on, rejected
by the guard) gives fair weights of 75.3, 981.4 and 62.7. All rows are in
`results/arm64-apple-m5-max-darwin/SUMMARY.md`.

Same chip under Linux and GCC 14 (Debian trixie in an OrbStack VM, measured
2026-12-08, `results/aarch64-apple-m5-max-orbstack-linux/NOTE.md`): ML-DSA 113.3,
SLH-DSA 1028.3 and Falcon 68.2, medians over 14 runs. One random-signature run
measured SLH-DSA at 1106.5, above 1100. The ground signatures of section 6 cost
6.3-6.6% more relative to Schnorr there (ground_L2 1235 vs 1159). The OS,
compiler and VM together move these weights by up to 16%; this run does not
separate them.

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
- The fair weight is relative to the platform's own Schnorr speed.
  libsecp256k1 uses x86_64 assembly on the author's Xeon and portable C with
  `__int128` here. Part of any cross-platform difference is in the denominator.

Limits of these numbers:

- Each bench process signs one fresh random message-key pair per scheme. SLH-DSA
  verify time depends on the signature, because WOTS+ verification runs
  `15 - digit` hash steps per chain. Its spread (about 9% here) is mostly that
  input variation, while ML-DSA and Falcon in the same processes stay within 2–3%.
  Section 6 covers what a signer who chooses the signature can do with this.
- Each bench verifies one signature repeatedly, so key and signature stay hot in
  L1 cache. A real block streams distinct signatures. Measured on 2026-12-10:
  this makes the Schnorr side 11% faster than 1,024 different signatures in
  turn here (12% under Linux, 7% on an Intel Xeon), while SLH-DSA gains nothing.
  The fair weights in this section are therefore too high by about that much
  against real Schnorr traffic. Section 6 has the numbers.
- The machine was not idle. These runs used the final build flags at load
  average 6–7 on 18 cores. An earlier build at load 35–75 gave medians within
  2% (SLH-DSA 967.3, max 1031.1). SLH-DSA moves most between runs because each
  process signs a fresh message. The M5 Max has two core tiers
  (6 "Super", 12 "Performance") and no efficiency cores. A run may land on
  either tier, and the bench does not record which.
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

It also covers pure-PQ blocks only. P2MR leaves share the BIP342 budget
(witness size + 50) with ordinary Schnorr checks. An SLH-DSA check charges 1100
of a roughly 7,900-byte signature's budget, and the rest can pay for about 136
Schnorr re-checks. A mixed block therefore stays at about the Taproot worst case
only if each PQ check's real cost is at most its charged weight. Section 6
tests that for SLH-DSA.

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

## 6. Adversarial SLH-DSA signatures

Details, method and raw data: `results/arm64-apple-m5-max-darwin/slh_grinding.md`.

SLH-DSA verify time is linear in SHA-256 compressions, and the count depends on
the signature: WOTS+ runs `15 - digit` steps per chain. A signer chooses the
randomizer R and so can search for a signature whose digits are small. A random
signature costs about 2194 compressions (sd 81). The theoretical maximum, which
no valid signature reaches, is 3894. Blockstream Research's SHRINCS parameter
report (2026-12-01, Appendix B) independently gives 2,193 average and 3,893
worst case. It notes the worst case depends only on the signed message. It does
not consider a signer choosing that message through R, or validation weights.

- Measured: a signature ground for 481 core-seconds, fixing the top two
  hypertree layers greedily, costs 2634 compressions. Its standalone fair weight
  is 1155 [1154..1155] over 5 runs, 5% above the assigned 1100. A random
  signature measures 968. A second rerun gave 1155.3 and 972.0.
- Inferred: more grinding gains slowly. The expected best is about 1182 after
  125 core-hours and about 1198 after 20,000 core-hours.
- Measured, block level: with `VerifyScript` and the ConnectBlock checker, a
  4 MWU block of mixed leaves stays below Taproot's worst case. Each leaf has
  one ground SLH-DSA check plus the 141 Schnorr re-checks its leftover budget
  pays for. Two runs put it 1.4% and 0.5% below Taproot (1.140 vs 1.157 s, 1.158
  vs 1.163 s), with non-overlapping ranges. A pure SLH-DSA block is 88% below.
- Why both hold: inside the interpreter a Schnorr check costs 14.45 µs, not the
  11.96 µs of a bare `secp256k1_schnorrsig_verify`. Against in-script Schnorr,
  the ground signature's fair weight is 967. Inferred: the mixed block passes
  Taproot only above about 3,005 compressions per signature.
- Inferred: an invalid signature can be ground toward the maximum cheaply, but
  it fails the spend, so it gets one check per failing transaction or block.

Inferred, not measured: the ground signature costs 1.19x a random one. That
ratio follows from the compression counts, so it should carry over to any
machine where verify time is linear in compressions. Applied to the author's x86 range for
random signatures (755-890), it gives about 900-1060, under 1100. The weight
may therefore be too low on arm64 and only just enough on his Xeon.
`contrib/slh-ground-sigs/` lets anyone time the same five signatures against
their own liboqs and libsecp256k1 builds with one command.

Update, 2026-12-10: the Schnorr side of this metric is one signature verified
in a loop, in the prototype's bench and in ours. `tools/secp/schnorr_pool_bench.c`
times the same verify over 1,024 different signatures, and `tools/slh/slh_pool.c`
does the equivalent for SLH-DSA. Median of three runs each; table and data are
in `docs/FINDINGS-2026-12-08-p521.md`, "The BIP-340 baseline repeats one
signature".

| platform | ground_L2, fixed Schnorr signature (prototype's metric) | Schnorr slower over different signatures | ground_L2 against different signatures |
|---|---|---|---|
| M5 Max, macOS | 1162 | 11.3% | about 1045 |
| M5 Max, Linux, GCC 14 | 1239 | 12.2% (three runs: 11.4-12.5%) | about 1104 (1101-1112) |
| Intel Xeon 6975P-C | 1094 | 6.6% | about 1026 |
| AMD EPYC 7763 | 862 | 5.1% | about 820 |

- Measured: the middle column, and that SLH-DSA verification is no faster when
  one signature is repeated (0.0-0.6%).
- Inferred: the right column is the left one divided by the middle one.
- So the ground signature exceeds 1100 by the prototype's own metric on the M5,
  but against Schnorr verification of different signatures it is under 1100 on
  macOS, the Xeon and the EPYC, and at 1100 within noise under Linux on the M5. A block
  holds different signatures, and a worst-case Taproot block can use a new one
  every second check for the same budget, so this is the comparison that bears on
  validation time. It agrees with the block-level result below.
- The 2026-12-07 figures above (1155, 968) were also taken against the fixed
  signature, with the fastest sample of each side. The kit now reports medians
  (1162).

So on this machine 1100 fails the prototype's own metric for a signer who
chooses the signature, but that metric flatters Schnorr by 5-12%. Against
different Schnorr signatures 1100 holds on three of the four setups and is at the
limit on the fourth, and the block-level worst case holds, by a margin
of 0.5-1.4%. Weight 1700 (inferred) covers the 3894-compression maximum (fair
weight 1693.6) on macOS with no assumption about grinding. Under Linux and GCC
on the same chip the same maximum works out to about 1800-1830 (inferred from
the ground signatures there, which cost 6.5% more relative to Schnorr). So 1700
is not enough everywhere. The value has to come from the slowest platform that
must keep up, which a Raspberry Pi run would show. A weight raise costs honest
spends nothing, because a signature adds its own 7,856 witness bytes to the
budget and a pure SLH-DSA leaf uses 16% of it even at 1100. The margin is
relative to this machine's Schnorr speed, and a slower core (section 3) could
change both results.

## 7. Sanitizers and fuzzing

Details, reproducers and rerun steps: `results/arm64-apple-m5-max-darwin/fuzz.md`.

Measured: about 126 million inputs over 17.9 core-hours under ASan+UBSan and
libFuzzer, plus 30 million under MSan for the liboqs verifiers alone. The
targets were the prototype's `pqsig_verify` and `p2mr_script`, a new
`pqsig_malleate`, and Core's script targets. Seeds were valid signatures and
P2MR spends, so the verifiers' inner paths were reached. There was no
memory-safety error, leak, timeout or nondeterminism.

- liboqs undefined behaviour on every ML-DSA-44 verify. The serial
  `KeccakP1600times4_ExtractBytes` is defined with `void *states` but called
  through a pointer typed `const void *` (`xkcp_dispatch.h:76`,
  `PlSnP-Fallback.inc:213`). Inferred: harmless on arm64 and x86-64, but a
  build with clang's `cfi-icall` would likely abort. Already known upstream: reported as liboqs issue #2644 (2026-10-23) and fixed by PR #2652.
  The fix is in 0.17.0-rc1.
  The 0.16.0 release the prototype pins still has it.
- Core's `script_flags` harness assumes that removing a flag never turns a
  valid spend invalid. Two prototype flags break that: removing `P2MR` while
  `DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` is set, and removing `P2MR_PQSIG`
  while `DISCOURAGE_OP_SUCCESS` is set. Both involve policy flags only. The
  first is how the prototype keeps v2 spends non-standard before activation.
  The second follows from any soft fork that turns OP_SUCCESS opcodes into
  checks.
- `pqsig_verify` only checks that verify answers the same twice, so it cannot
  catch a wrong accept. `pqsig_malleate` (`tools/fuzz/core/`) edits a valid
  signature, key or message and requires that only the original verifies, also
  through the signature cache.

## Rerun

    scripts/build_deps.sh
    python3 scripts/bench_verify.py --runs 7
    python3 scripts/summarize.py results/<host_id>/verify.jsonl
    scripts/matched_recipe.sh 5      # needs the patched Core build
    scripts/run_core_tests.sh build/core-pq build-strict <liboqs.dylib|.so> <out-dir>

Sections 6 and 7 have their own steps in `results/<host_id>/slh_grinding.md`
and `results/<host_id>/fuzz.md`.

## Not done

- Raspberry Pi or other low-end ARM numbers.
- MSan on Core and the prototype's wrapper (only liboqs ran under MSan), and fuzzing on x86-64.
- A fixed signature corpus inside the upstream `pq_verify_bench` (section 6
  uses its own tools and a reproducible corpus instead).
- SLH-DSA grinding on a GPU, or against a slower core's Schnorr speed.
