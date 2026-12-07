# pq-bench

Reproduces the post-quantum signature verify costs of
[DarkincStudio/bitcoin-pq-softfork](https://github.com/DarkincStudio/bitcoin-pq-softfork)
and checks one claim: the prototype's validation weights (ML-DSA-44 150,
SLH-DSA-SHA2-128s 1100, Falcon-512 100) are at least the fair weight on your
platform. Fair weight = 50 x verify_us(PQ) / verify_us(BIP340 Schnorr).

The prototype's own `tools/pq_verify_bench.cpp` runs unchanged at a pinned commit.
This repo builds it and parses its output. See `docs/DESIGN.md`.

## Rerun

Needs git, cmake, ninja, a C++17 compiler, python3 (stdlib only).

```
scripts/build_deps.sh
python3 scripts/bench_verify.py --runs 5
python3 scripts/summarize.py results/<host_id>/verify.jsonl
```

## Running on a Raspberry Pi / Linux

Debian, Ubuntu and Raspberry Pi OS (arm64 or x86_64):

```
sudo apt install git cmake ninja-build g++ python3
scripts/build_deps.sh
python3 scripts/bench_verify.py --runs 5
python3 scripts/summarize.py results/<host_id>/verify.jsonl
```

`<host_id>` is printed by `bench_verify.py` (`wrote results/<host_id>/verify.jsonl`); on a Pi it is built from the
device-tree model, else `lscpu`, else the Arm core id. Let the board cool down and run on a quiet system first;
report the load average and any throttling with the result. The first build takes a few minutes.

`VENDOR_DIR` (default `./vendor`) and `BUILD_DIR` (default `./build`) override
locations. `build_deps.sh` refuses to build from a source checkout with local changes and writes
`$BUILD_DIR/manifest.json`: source commits, full cmake flags per variant, the compiler version line and the
sha256 of each `liboqs.a`, `libsecp256k1.a` and bench binary. An artifact is reused only if the manifest records
the same inputs and its hash still matches, so rerunning with nothing changed is a no-op and any change rebuilds.
`bench_verify.py` checks the bench binary hashes against the manifest before running and stamps every record's
`platform` block from it. `python3 -m unittest` runs the controls.

`bench_verify.py` takes `--runs N` (N >= 1), `--scale S` (1..107374) and `--out PATH`. Variants alternate per run
(odd runs strict then native, even runs native then strict); each record's `order` (0 or 1) is its position in the run.

## Variants

- `strict`: liboqs with every CPU extension off. The build the prototype's consensus guard intends to accept.
  The build script fails if `oqsconfig.h` still enables any ARM/AVX feature or arch-specific variant.
- `native`: informational only; it never affects the exit code. The prototype's documented flags. On arm64 this enables aarch64 ML-DSA and Falcon code that the prototype's `#error` guard rejects. Measured to show the size of the gap.

## Reading verdicts

Per (variant, scheme), over all runs:

The fair weight is recomputed from `verify_us` and `schnorr_us`, not read from the printed integer. Each timing is
printed to 0.01 us, so each run carries an interval of +/-0.005 us on both timings.

- `OK`: at least 5 runs, all verified, and every run's interval is entirely at or below the assigned weight.
- `VIOLATION`: some run's interval lies entirely above the assigned weight.
- `INCONCLUSIVE`: fewer than 5 runs, a failed verify, a missing scheme, or a run whose interval straddles the
  assigned weight ("within rounding of the threshold").

`summarize.py` checks the dataset before any verdict: schema version, field types (`ok` a real boolean), one
`host_id` and one platform block, one row per (run, variant, scheme), finite positive timings, and `fair_weight`
consistent with the timings. Only the `strict` variant decides the exit code; `native` is reported but informational.

| exit | meaning |
|---|---|
| 0 | OK |
| 1 | VIOLATION |
| 2 | INCONCLUSIVE |
| 3 | invalid dataset (reason on stderr, no verdict) |
| 64 | usage error |

Margin is assigned minus max recomputed fair weight. A margin smaller than the
run-to-run spread (see `SUMMARY.md` for each host) means noise could flip the
verdict, so rerun on a quiet machine and report the load average with the result. `secp_commit` is Bitcoin Core's commit because
libsecp256k1 is a subtree of Core.

Committed results: `results/<host_id>/verify.jsonl` and `SUMMARY.md`.

## Transaction weights

`tests/functional/pq_tx_weights.py` is a Bitcoin Core functional test that builds 1-input and 2-input
consolidations for P2TR key path, ML-DSA-44, SLH-DSA-SHA2-128s and Falcon-512 (depth-1 P2MR leaf), all paying one
fixed P2TR output. Every transaction must pass `testmempoolaccept` and be mined. It reads Core's
`test_framework` from `build/core-pq` and needs the patched build plus liboqs:

```
PQ_LIBOQS=$PWD/build/oqs-install-shared/lib/liboqs.dylib \
  python3 tests/functional/pq_tx_weights.py \
  --configfile=$PWD/build/core-pq/build-strict/test/config.ini
```

It writes `results/<host_id>/tx_weights.json` (serialized transactions, prevouts, leaf script, commits) and
`tx_weights.md` (table and a comparison with the BIP-360 prototype author's 1-in numbers). Set `BQ_ROOT` if the
checkout is not next to `build/`. PQ signatures are randomized, so txids change per run; weights do not.
