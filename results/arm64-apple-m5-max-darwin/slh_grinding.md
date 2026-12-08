# SLH-DSA-SHA2-128s under signature grinding (arm64, Apple M5 Max)

Host: Apple M5 Max, macOS 27.0.1, Apple clang 21.0.0. Prototype `486de72` on
Bitcoin Core v32.1, liboqs 0.16.0 strict build (the same artifacts as
`FINDINGS-2026-12-07-arm64.md`). Generated tables: `slh/tables.md`
(`scripts/slh_report.py`). Raw data: `slh/`. Each number is labelled measured,
inferred (computed from measured numbers with a stated model) or guess.

## Decision

**Weight 1100 is not sufficient for adversarial SLH-DSA signatures on this
machine, by the prototype's own metric.** The block-level worst case still stays
below Taproot's.

- Measured: a signature ground for 481 core-seconds (L=2, below) costs 2634
  SHA-256 compressions to verify. A typical one costs 2194. Its standalone
  fair weight (50 x verify / bare libsecp256k1 Schnorr) is 1154.6
  [1154.3..1154.9] over 5 runs, 5% above 1100. A random signature measures
  968.0 [965.0..972.4].
- Inferred: grinding gains slowly. The expected best is about 2700
  compressions (fair weight 1182) after 125 core-hours and about 2740 (1198)
  after 20,000 core-hours. Fixing all six upper layers greedily needs about
  2.7 million core-hours of search and gives about 2691 (1178).
- Measured, block level: in `VerifyScript` with the ConnectBlock checker, a
  4 MWU block of mixed leaves is 1.4% faster than Taproot's worst case
  (1.140 s vs 1.157 s). Each mixed leaf has one ground SLH-DSA check plus the
  141 Schnorr re-checks its leftover budget pays for. A pure SLH-DSA block is
  88% faster (0.142 s).
- Why both hold: inside the interpreter a Schnorr check costs 14.45 us, not
  the 11.96 us of a bare `secp256k1_schnorrsig_verify`. Measured that way, the
  ground signature's fair weight is 967. Inferred: a signature overtakes 22
  in-script Schnorr checks only above about 3,005 compressions. The theoretical
  maximum of 3894, which needs every WOTS+ message digit to be 0 and no valid
  signature reaches, would put the mixed block 3.8% above Taproot.

**Suggested weight: 1700** (inferred). That is the standalone fair weight of a
3894-compression signature on this machine (1693.6), so it needs no grinding
assumption. It costs honest spends nothing. A signature adds its own 7,856
witness bytes to the budget, so a pure SLH-DSA leaf uses only 16% of its budget
(13,200 of 94,805 in the 12-check input) even at 1100. A higher weight only
shrinks the leftover budget that mixed leaves spend on Schnorr re-checks.

Under Linux and GCC on the same chip the same maximum works out to about
1800-1830 (inferred from the ground signatures there, which cost 6.5% more
relative to Schnorr). So 1700 is not enough everywhere. The value has to come
from the slowest platform that must keep up, which a Raspberry Pi run would
show. See `results/aarch64-apple-m5-max-orbstack-linux/NOTE.md`.

**What would change this.**

- A slower core where SLH-DSA costs more relative to Schnorr. The author's x86
  median is 755-890 and a Raspberry Pi is unmeasured. The 1.75x ratio from
  random to theoretical maximum is a property of the code and holds anywhere
  verify time is linear in compressions. The absolute fair weights do not.
- A consensus rule that measures against in-script Schnorr. Then 1100 already
  covers every realistic ground signature on this machine.
- A cheaper attack. Greedy L picks the best of 512 per layer. Searching more
  subtrees per layer (other keys or other upper choices) moves a layer's
  expected best from 351.6 (512 options) to 387.3 (262,144 options), per the
  exact model. That adds about 36 compressions per layer at 512 times the root
  cost, still far below 3,005. A GPU makes the R search far faster (guess:
  around 1e10 tries per second). That makes L=4 or L=5 cheap, but those only
  reach about 2535 and 2613 expected compressions (inferred).

## Method

### Cost model

SLH-DSA verify is SHA-256 work. liboqs 0.16.0 builds `slh_dsa_c`. With
`-DSLH_EXPERIMENTAL`, that code counts every SHA-256 compression in
`sha2_256_compress_count`. `tools/slh/slhx.c` compiles the unmodified vendor
sources with that flag and the same optimisation flags liboqs uses. It
`#include`s `slh_dsa.c` to reach the static helpers, so the vendor file stays
untouched. For each signature it records the exact compressions of one
`slh_verify` call, the same pure, empty-context call that `OQS_SIG_verify`
makes. It also replays the verify path layer by layer and records each of the
7 hypertree layers' WOTS+ chain steps, sum(15 - digit) over 35 digits.

`slhx` only counts work. All timing uses `tools/slh/slh_time.c`, linked
against the strict `liboqs.a` and the `libsecp256k1.a` that
`scripts/build_deps.sh` built (sha256 `cb376964…` and `977825e3…`, the
manifest's). For each signature it takes k samples alternating one
`OQS_SIG_verify` with one batch of 8 `secp256k1_schnorrsig_verify` calls on the
upstream bench's key and message. It reports min and median of each. Fair
weight = 50 x SLH-DSA min / Schnorr min, from the same record.

Exact model (`scripts/slh_report.py`, no sampling). A layer whose message has
32 digits d costs csum + 45 - hexdigitsum(csum), with csum = sum(15 - d). This
is always a multiple of 15, because 16 = 1 (mod 15). Its range is 45..510. A
verify costs 324 fixed compressions plus the 7 layers.

### Who controls which layer

The verifier never checks how R was made, so a signer can pick any 16-byte R.
H_msg(R, PK, M) yields FORS indices, idx_tree (54 bits) and idx_leaf.
Layer j >= 1 signs the root of the layer j-1 XMSS tree at address
idx_tree >> 9(j-1). That root is fixed by the key and the top 54 - 9(j-1) bits
of idx_tree. Layer 0 signs the FORS root, which is new for every R.

The attacker strategy measured here is "greedy L":

1. For the top layer, compute all 512 candidate subtree roots and keep the one
   whose message costs most. Repeat one layer down, under the chosen subtree,
   L times. That is L x 150M compressions, about 16 core-seconds per layer.
   This precomputation depends only on the key, not on the message.
2. Search R until idx_tree starts with the chosen 9L bits. Each try is one
   H_msg, 4 compressions, and a hit comes about every 2^(9L) tries.
3. Sign each hit. Its lower 7 - L layers are random. Keep the most expensive.

L = 0 is plain randomizer grinding: every R is a candidate. Signing every hit
in full overstates the attacker's cost. Scoring a hit needs only the FORS root and
the 6 - L lower subtree roots. That is 87% of a signature at L = 0 and 60% at
L = 2 (inferred from the per-tree costs).

## Results

### Verify time is linear in compressions (measured)

2000 signatures, each with a fresh key, message and opt_rand derived from its
id (`slh/corpus_gen.csv`). Their compressions match the exact model: mean
2194.8 vs 2193.9, sd 81.3 vs 80.0, max 2454 of a possible 3894. The fixed part
is 324 for every signature. That confirms the reviewer's DP: mean 2194, sd
about 80 (3.65%), maximum 3894. Blockstream Research's
[SHRINCS parameter report](https://blockstreamresearch.github.io/SPHINCS-Parameters/site/report.pdf)
(2026-12-01, Appendix B) gives the same figures independently: 2,193 average
and 3,893 worst case, one less than ours because of a counting convention
(inferred). It says the worst case "depends solely on the message being signed".
It does not consider that the signer picks that message through R, which is
what this note measures.

Timing used k=31 per signature, under load average 10-12 on 18 cores from
unrelated containers. 1879 records ran with Schnorr within 2% of its median.
On those, verify_us = 5.60 + 0.1029 x compressions, with residual sd 0.56 us
(0.24% of a verify). The other 121 ran about 4% slower on both sides, which
points to another core or clock state. The per-record ratio
slh_min / schnorr_min cancels that, so all fair weights below come from it:
fair weight = 50 x (0.483 + 0.0085743 x compressions). The ratio fit crosses 1100 at 2509 compressions. The model
gives a random signature a 6.2e-5 chance of exceeding that, matching the
reviewer's 6e-5.

Limiter: SHA-256 compression throughput, about 103 ns per compression on one
core. Three independent measurements agree: the corpus fit (102.9 ns), the
instrumented signer (2.218M compressions in 0.233 s, 105 ns), and the slope
between the random and ground signatures inside `VerifyScript` (103.3 ns).
Every verify returned success.

### Grinding (measured; costs from per-process timers, machine under load)

Key seed 100000, message = leaf A's sighash. Best compressions after N signed
candidates, with the exact model's expected best beside it:

| strategy | N | core-s | best | model E[best] |
|---|---|---|---|---|
| L=0 (randomizer only) | 1,000 | 304 | 2439 | 2459 |
| L=0 | 12,000 | 3,727 | 2514 | 2511 |
| L=1 | 12,000 | 3,673 | 2604 | 2579 |
| L=2 | 1,000 | 481 | 2634 | 2603 |
| L=2 | 12,000 | 5,403 | 2634 | 2644 |
| L=3 | 120 | 8,407 | 2604 | 2617 |

Leaf C's sighash ground the same way (L=2, 12,000 candidates) reached 2664.
Every candidate verified. The greedy top-layer costs for this key are 360,
360, 345, 345, 345, 345 chain steps, against a model mean of 267 and an
expected best of 512 of 351.6. Larger budgets are in the frontier table of
`slh/tables.md` (inferred).

Timed with `slh_time`: 5 serial runs, k=1001 each, load average 10-11 before
each run.

| signature | compressions | verify min us | fair weight |
|---|---|---|---|
| typical | 2199 | 231.46 | 968.0 [965.0..972.4] |
| L=0 best | 2514 | 263.75 | 1103.7 [1102.2..1105.2] |
| L=1 best | 2604 | 273.25 | 1143.0 [1141.0..1144.5] |
| L=2 best | 2634 | 276.25 | 1154.6 [1154.3..1154.9] |

The ratio fit predicted each of these to within 1.2.

### Block level (measured)

The test case `p2mr_pq_slh_grind_bench`
(`tools/slh/core/p2mr_pq_slh_grind_bench.patch`) was added to a copy of the
patched tree. It times `VerifyScript` with `CachingTransactionSignatureChecker`
(store=false, empty cache), the ConnectBlock path for a block whose
transactions never reached the mempool. The 4 MWU figure counts every byte as
witness, as `p2mr_pq_worstcase_bench` does.

- A: 12 x `<pk> OP_CHECKSLHSIGVERIFY`, 12 copies of one signature.
- C: 12 x (`OP_ROT <pk> OP_CHECKSLHSIGVERIFY`, 141 x `OP_2DUP OP_CHECKSIGVERIFY`),
  then 9 more re-checks and `OP_CHECKSIG`. 1702 Schnorr checks with 17 budget
  units left.
- T, Taproot reference: 2000 Schnorr re-checks, with an annex supplying the
  budget, which the interpreter never touches. 0 units left.

5 serial processes, 5 rounds each, each round taking the min of 11 runs. Load
average 6.5-8 during the runs.

| case | input ms, median [min..max] | 4 MWU block s | vs Taproot |
|---|---|---|---|
| A typical (2199) | 2.816 [2.810..2.829] | 0.119 | -89.7% |
| A ground (2634) | 3.355 [3.350..3.362] | 0.142 | -87.8% |
| C typical (2214) | 27.421 [27.177..27.586] | 1.116 | -3.5% |
| C ground (2664) | 28.006 [27.767..28.204] | 1.140 | -1.4% |
| T Taproot | 28.902 [28.797..29.477] | 1.157 | 0 |

The C ground and T ranges do not overlap. A block needs one ground signature
per input, since each input's sighash differs. With about 41 inputs of 98 kB
per block, that is roughly 41 x 0.13 core-hours for L=2 at 1,000 candidates
each (inferred). That is affordable, which is why ground signatures are the
right worst case.

### Independent rerun (measured)

A second person reran two steps from the same artifacts, at load average
about 4.7:

- `slh_grind.py time build/slh/A_sel.bin --k 301`
  (`slh/A_sel_time_verify_rerun.csv`): fair weight 972.0 for the typical
  signature and 1155.3 for the L=2 ground one, all `ok=1`.
- `slh_grind.py core ... --runs 1`, 5 rounds
  (`slh/core_bench_verify_rerun.txt`): C ground 1.158 s [1.157..1.160],
  Taproot 1.163 s [1.163..1.164], so -0.5% instead of -1.4%. The ranges still
  do not overlap. C typical is -2.5% and the pure SLH-DSA blocks are unchanged.

The mixed block stays below Taproot, but the margin is between 0.5% and 1.4%
depending on the run.

### Invalid signatures (inferred, not measured)

Every layer's message is computed from bytes in the signature, and the root
check happens only at the end. So an invalid signature can be cheaply ground
toward much higher cost, near the theoretical maximum. It fails the script,
though, and a non-empty failing check fails the whole spend. That gives at most
one such check per failing transaction or block, the same exposure as any
failed signature check.

## Rerun

From the repository root, after `scripts/build_deps.sh` and with the patched
Core tree at `build/core-pq`:

    scripts/build_slh_tools.sh
    python3 scripts/slh_grind.py corpus --n 2000 --jobs 12
    python3 scripts/slh_grind.py time build/slh/corpus.bin --k 31 --out corpus_time.csv
    scripts/build_core_slh.sh build/core-pq build/oqs-install-strict build/core-pq-slh
    PQ_SLH_PK=$(build/slh/slhx pk 100000) build/core-pq-slh/build-slh/bin/test_bitcoin \
      -t p2mr_pq_tests/p2mr_pq_slh_grind_bench --log_level=message   # prints sighash A and C
    A=f965b762d6971c9602a164bad46d2265b647b22c27338ec2f55b7b123e5fb97e
    C=90a748d5cc92bde462ca551b2f1129a8157e3afbd6582acf143f386df0e88c2e
    for L in 0 1 2; do python3 scripts/slh_grind.py grind --key 100000 --msg $A --layers $L --hits 12000 --tag A_L$L; done
    python3 scripts/slh_grind.py grind --key 100000 --msg $A --layers 3 --hits 120 --tag A_L3
    python3 scripts/slh_grind.py roots --key 100000 --layers 6
    python3 scripts/slh_grind.py grind --key 100000 --msg $C --layers 2 --hits 12000 --tag C_L2
    python3 scripts/slh_grind.py grind --key 100000 --msg $C --layers 0 --hits 24 --tag C_L0
    python3 scripts/slh_grind.py select --prefix A_
    python3 scripts/slh_grind.py select --prefix C_
    for i in 1 2 3 4 5; do python3 scripts/slh_grind.py time build/slh/A_sel.bin --k 1001 --out A_sel_time_r$i.csv; done
    python3 scripts/slh_grind.py core results/<host_id>/slh/core_spec.csv --runs 5
    python3 scripts/slh_report.py > results/<host_id>/slh/tables.md

Every signature is reproducible from the CSVs: corpus signature i comes from
`slhx gen i 1`, and any ground signature from
`slhx eval <key> <msg> <R> <out.bin>`. `core_spec.csv` lists the four the
Core bench used. Run timing steps one at a time. Grinding and corpus
generation are parallel and must not overlap a timing step.

## Limits

- The machine was shared: load average 5-14 on 18 cores from unrelated
  containers. Timings alternate SLH-DSA and Schnorr per sample, so both sides
  see the same noise. Repeated runs stayed within 0.7% (standalone) and 1.5%
  (Core inputs).
- macOS gives no core pinning. Records on a slower core show up as a second
  cluster of Schnorr times and cancel out in the per-record ratio.
- One key was used for grinding. Its greedy top layers (2100 chain steps over
  six layers) sit close to the model's expected 6 x 351.6 = 2110.
- The 1e5 and 1e6 candidate points are inferred, not run. The measured points
  up to 12,000 track the model within 1.5%.
- Main later changed the strict liboqs flags and the standalone secp256k1
  configure (`23cae9f`, `d707881`). The compression counts do not depend on
  build flags. The standalone timing was rerun against the rebuilt artifacts
  (`slh/A_sel_time_newbuild.csv`, same signatures by hash, load about 6): fair
  weight 970.8 typical and 1158.7 for L=2, within 0.4% of the earlier runs. The
  Core block bench was not rebuilt against them.
