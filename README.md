# bitcoin-quantum

Independent measurements of the post-quantum signature costs in
[DarkincStudio/bitcoin-pq-softfork](https://github.com/DarkincStudio/bitcoin-pq-softfork),
a prototype of BIP-360 (P2MR) with ML-DSA-44, SLH-DSA-SHA2-128s and Falcon-512
signature opcodes on Bitcoin Core v32.1.

The main question: are the prototype's validation weights (ML-DSA-44 150,
SLH-DSA-SHA2-128s 1100, Falcon-512 100) at least the fair weight on other
hardware? Fair weight = 50 x verify_us(PQ) / verify_us(BIP340 Schnorr), the
tapscript budget per signature check.

## Results so far

Apple M5 Max (arm64, macOS), 2026-12-07. Full note with every caveat:
[`docs/FINDINGS-2026-12-07-arm64.md`](docs/FINDINGS-2026-12-07-arm64.md).

- The documented liboqs build fails on arm64. Four extra cmake flags fix it.
- The prototype's Core tests, functional tests and BIP-360 vectors pass on arm64.
- With random signatures, no scheme exceeds its weight. SLH-DSA has the least
  headroom: median 989, worst run 1044 against 1100.
- The same chip under Linux and GCC 14 (OrbStack VM) gives different weights:
  ML-DSA 113, SLH-DSA 1028, Falcon 68. One of 14 SLH-DSA runs measured 1106,
  over 1100, and the ground signature measures 1235
  ([`NOTE.md`](results/aarch64-apple-m5-max-orbstack-linux/NOTE.md)). The OS,
  compiler and VM together move the weights by up to 16%.
- x86_64 (AMD EPYC 7763, GitHub-hosted runner, GCC 13): ML-DSA 123,
  SLH-DSA 708 (worst run 766), Falcon 58, all under their weights
  ([`NOTE.md`](results/x86_64-amd-epyc-7763-64-core-processor-linux-github-actions/NOTE.md)).
- A signer can grind SLH-DSA signatures that cost more to verify. One ground for
  8 core-minutes measures 1155 here, over 1100, by the prototype's metric. That
  metric times one Schnorr signature in a loop, which runs 11% faster here than
  different signatures do (7% on an Intel Xeon); SLH-DSA gains nothing from
  repetition. Against different Schnorr signatures the ground signature is about
  1045 here, 1104 under Linux on the same chip and 1026 on the Xeon
  (`tools/secp/schnorr_pool_bench.c`, `tools/slh/slh_pool.c`). On an x86 AMD EPYC
  7763 it measures 854 (GitHub runner, measured with
  [`contrib/slh-ground-sigs/`](contrib/slh-ground-sigs/)); the author's Xeon is not measured. A worst-case mixed block still
  validates 0.5-1.4% faster than Taproot's worst case
  ([`slh_grinding.md`](results/arm64-apple-m5-max-darwin/slh_grinding.md)).
- 1-in and 2-in transaction weights for each scheme, with serialized
  transactions.
- 18 core-hours of sanitizer fuzzing found no memory-safety bug. It found one
  undefined-behaviour bug in liboqs's ML-DSA path (already fixed upstream after
  the pinned 0.16.0), and two prototype flags that
  break an assumption in one of Core's fuzz harnesses
  ([`fuzz.md`](results/arm64-apple-m5-max-darwin/fuzz.md)).
- P-521 for the working group's CHECKSIGMUX design (2026-12-08, macOS and Linux on the M5, and x86 on an AMD
  EPYC 7763): a P-521 verify plus key parse costs 11-16 BIP-340 checks with the fastest library measured (40-70 with OpenSSL's
  default `Configure` build or BoringSSL). A single-key P-521 leaf gets a budget of 258-290 against a fair cost of 535-802, so
  it does not fit. Charging the cost that fits would allow about 1.8-2.8x Taproot's worst-case validation
  time (inferred). Hybrid SHRINCS + P-521 leaves fit
  ([`FINDINGS-2026-12-08-p521.md`](docs/FINDINGS-2026-12-08-p521.md)). Measured the same way, SQIsign
  costs 5400-7800 units against a budget of 375, and its dimension-4 variant 14500-50500 against 315.

Not yet measured: slower ARM cores (Raspberry Pi), bare-metal x86, Intel for the PQ and P-521 benches.

## Layout

| path | what |
|---|---|
| `scripts/` | build, bench, summary, Core test, SLH-DSA grinding, fuzzing and report tools |
| `tools/slh/` | SLH-DSA compression counter, grinder, timer, and a Core bench patch |
| `tools/fuzz/` | extra fuzz target patch, standalone liboqs fuzzer, UBSan suppression |
| `tools/p521/` | P-521 verify bench (OpenSSL, AWS-LC, BoringSSL) timed against libsecp256k1 Schnorr |
| `tools/iso/` | SQIsign verify bench (reference C, sqisign-rs) timed against libsecp256k1 Schnorr |
| `tests/` | unit tests for the scripts (`python3 -m unittest discover -s tests`) and a Core functional test for transaction weights |
| `contrib/` | material for other people: the ground-signature timing kit, and tested patches for the prototype in `contrib/upstream/` |
| `results/<host_id>/` | raw data, the build manifest and generated summaries per machine |
| `docs/` | design, findings, and the two AI reviews in `docs/reviews/` |
| `contrib/upstream/` | patches prepared for the prototype (not sent), with the logs that verify them |

The prototype's own `tools/pq_verify_bench.cpp` runs unchanged at a pinned
commit. This repo builds it and parses its output. See `docs/DESIGN.md`.

## How this was made

The scripts and notes were written with AI coding assistants (Claude), and two
other models reviewed them (`docs/reviews/`). Every number in the results comes
from a committed script and was rerun before publishing. Treat this as
measurement and tooling for review, not as a proposal.

## Rerun

Needs git, cmake, ninja, a C++17 compiler, python3 (stdlib only).

```
scripts/build_deps.sh
python3 scripts/bench_verify.py --runs 7
python3 scripts/summarize.py results/<host_id>/verify.jsonl
```

## Running on a Raspberry Pi / Linux

Debian, Ubuntu and Raspberry Pi OS (arm64 or x86_64):

```
sudo apt install git cmake ninja-build g++ python3
scripts/build_deps.sh
python3 scripts/bench_verify.py --runs 7
python3 scripts/summarize.py results/<host_id>/verify.jsonl
```

`<host_id>` is printed by `bench_verify.py` (`wrote results/<host_id>/verify.jsonl`); on a Pi it is built from the
device-tree model, else `lscpu`, else the Arm core id, else the CPU vendor. A VM guest often cannot see the CPU
model (on Apple silicon it reads only `Apple`); name it with `--host-id`, e.g. `aarch64-apple-m5-max-orbstack-linux`.
Let the board cool down and run on a quiet system first;
report the load average and any throttling with the result. The first build takes a few minutes.

**x86_64 on GitHub Actions.** `.github/workflows/x86-bench.yml` is started by hand (`gh workflow run
x86-bench.yml`). On a hosted `ubuntu-24.04` runner it runs the unit tests, then `scripts/ci_bench.sh`: the
builds, then two sets of the PQ verify bench, the SLH-DSA ground-signature kit and the P-521 bench. Results go
to the run summary and to a `results` artifact, with the runner's CPU and image in `runner.txt`. Hosted runners
are shared VMs, so treat their numbers as one more platform, not a quiet one.

`VENDOR_DIR` (default `./vendor`) and `BUILD_DIR` (default `./build`) override
locations. `build_deps.sh` refuses to build from a source checkout with local changes and writes
`$BUILD_DIR/manifest.json`: source commits, full cmake flags per variant, the compiler version line and the
sha256 of each `liboqs.a`, `libsecp256k1.a` and bench binary. An artifact is reused only if the manifest records
the same inputs and its hash still matches, so rerunning with nothing changed is a no-op and any change rebuilds.
`bench_verify.py` checks the bench binary hashes against the manifest before running and stamps every record's
`platform` block from it. `python3 -m unittest` runs the controls.

`bench_verify.py` takes `--runs N` (N >= 1), `--scale S` (1..107374), `--out PATH` and `--host-id ID`. Variants alternate per run
(odd runs strict then native, even runs native then strict); each record's `order` (0 or 1) is its position in the run.

## Variants

- `strict`: liboqs with every CPU extension off. The build the prototype's consensus guard intends to accept.
  The build script fails if `oqsconfig.h` still enables any ARM/AVX feature or arch-specific variant. SSE and
  SSE2 are allowed: liboqs defines them on every x86_64 build, and in 0.16.0 they change no compiled code.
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
