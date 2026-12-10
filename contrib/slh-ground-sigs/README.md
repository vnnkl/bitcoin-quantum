# Ground SLH-DSA-SHA2-128s signatures: time them yourself

This kit times five SLH-DSA-SHA2-128s signatures against BIP340 Schnorr
verification on your machine, with your own liboqs and libsecp256k1. It reports
each signature's fair weight, 50 x verify time / Schnorr verify time, next to
the prototype's weight of 1100, against two Schnorr baselines: a bare BIP340
verify on a parsed key (the prototype's own benchmark), and x-only key parse +
verify (what a tapscript CHECKSIG does).

Why: WOTS+ verification cost depends on the signature, and the signer chooses
it through the randomizer R. Searching R gives valid signatures that cost
about 20% more to verify than a random one.

## Run

You need a C compiler and POSIX sh. Pass the liboqs 0.16.0 install that the
prototype's `scripts/build.sh` built, and either a libsecp256k1 install
prefix or the Bitcoin Core build dir:

    PQ=/path/to/bitcoin-pq-softfork
    contrib/slh-ground-sigs/run.sh "$PQ/oqs-install-portable" "$PQ/bitcoin/build-pq"

It checks `sigs.bin` against `sigs.bin.sha256` and builds `slh_time.c`
against your libraries. It then runs 5 rounds of 1001 samples (each sample
is one `OQS_SIG_verify`, 8 bare Schnorr verifies and 8 parse + verifies, in
alternating order). That
takes well under a minute. Use an idle machine, and do not run it under
emulation (Rosetta, QEMU): the timings would mean nothing.
`ROUNDS`, `K`, `CC` and `OUT_DIR` override the defaults.

## Read the output

`summary.txt` in the output dir holds host, CPU, compiler, load average per
round, the liboqs version and CPU extensions, the sha256 of both libraries,
then the table:

- `compressions`: SHA-256 compressions one verify of that signature costs
  (`sigs.csv`). `random` is a typical signature. `ground_L0` to `ground_L3`
  are the costliest ones found by searching R, with the top L hypertree layers
  fixed to the costliest subtrees.
- `verify_us`, `schnorr_us`: median sample per round, median over rounds.
  `schnorr_us` is the bare verify.
- `fair_weight`: 50 x verify / bare Schnorr from each round's medians, median
  over rounds, with the range over rounds: the prototype's metric, so
  `vs_1100` compares like with like.
- `checksig_us`, `checksig_weight`: the same against parse + verify. This is
  the baseline `scripts/bench_p521.py` and `scripts/bench_iso.py` divide by,
  and the one `scripts/ci_bench.sh` takes for the SHA256 cost per compression. `vs_1100` is how far above or below 1100 it is.
- `ok`: 1 if every verify of that signature succeeded. Any other value fails
  the run.

On an Apple M5 Max under macOS the result is about 974 for `random` and 1162
for `ground_L2` in the `fair_weight` column, and 824 and 983 in
`checksig_weight`. Your numbers are the ones that count. Please send back
`summary.txt`.

Both columns divide by one Schnorr signature verified in a loop, as the
prototype's bench does. libsecp256k1 takes 5-12% longer on different signatures
than on one repeated, and SLH-DSA does not (`tools/secp/schnorr_pool_bench.c`,
`tools/slh/slh_pool.c` in this repository). So against a block of different
Schnorr signatures the weights here are too high by that much: `ground_L2` is
about 1045 on the M5, not 1162.

## Where the signatures come from

`sigs.bin` holds five records of pk (32 bytes), message (32), signature
(7856). `sigs.csv` lists each record's key seed, public key, message, R,
compression count and sha256. They are the signatures selected in
`results/arm64-apple-m5-max-darwin/slh_grinding.md`. To rebuild them from the
committed CSVs (after `scripts/build_deps.sh`):

    scripts/build_slh_tools.sh
    python3 scripts/slh_ground_kit.py

This re-signs each row of `results/arm64-apple-m5-max-darwin/slh/A_labels.csv`,
checks its compression count and rewrites the three files. The sha256 stays
`ffcc5611…0e03`. `slh_time.c` is a copy of `tools/slh/slh_time.c`.

Blockstream Research's
[SHRINCS parameter report](https://blockstreamresearch.github.io/SPHINCS-Parameters/site/report.pdf)
(2026-12-01, Appendix B) published the average and worst-case verify costs
independently: 2,193 and 3,893 compressions. This kit measures how much of
that range a signer reaches by grinding R.
