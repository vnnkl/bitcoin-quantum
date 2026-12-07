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

`VENDOR_DIR` (default `./vendor`) and `BUILD_DIR` (default `./build`) override
locations. Existing sources and builds are reused, so rerunning is a no-op.
`python3 -m unittest` runs the controls.

## Variants

- `strict`: liboqs with every CPU extension off. The build the prototype's consensus guard intends to accept.
  The build script fails if `oqsconfig.h` still enables any ARM/AVX feature or arch-specific variant.
- `native`: the prototype's documented flags. On arm64 this enables aarch64 ML-DSA and Falcon code that the prototype's `#error` guard rejects. Measured to show the size of the gap.

## Reading verdicts

Per (variant, scheme), over all runs:

- `OK`: at least 5 runs, all verified, max fair weight <= assigned.
- `VIOLATION`: some run's fair weight exceeds the assigned weight. Exit code 1.
- `INCONCLUSIVE`: fewer than 5 runs, a failed verify, or a missing scheme. Exit code 2.

Margin is assigned minus max fair weight. Small margins (strict Falcon-512 on the
committed M5 Max result is +17) mean run-to-run noise could flip the verdict, so
rerun on a quiet machine. `secp_commit` is Bitcoin Core's commit because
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
