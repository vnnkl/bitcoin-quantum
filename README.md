# bitcoin-quantum

Independent measurements of what signature verification costs in two proposals for a Bitcoin
cryptography upgrade:

1. [DarkincStudio/bitcoin-pq-softfork](https://github.com/DarkincStudio/bitcoin-pq-softfork), a
   prototype of BIP-360 (P2MR) with ML-DSA-44, SLH-DSA-SHA2-128s and Falcon-512 signature opcodes on
   Bitcoin Core v32.1. Question: are its validation weights (150, 1100, 100) at least the fair weight
   on other hardware?
2. The P-521 and SHRINCS design on
   [Delving](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) and its
   CHECKSIGMUX budget of 50 + witness bytes per input. Question: what does a P-521 check cost, and do
   the alternatives raised in that thread (P-384, a 384-bit GLV curve, SQIsign) cost less?

Fair weight or fair cost = 50 x verify time / BIP-340 Schnorr verify time, measured in one process
against libsecp256k1. 50 is what tapscript charges for one Schnorr check.

## Results so far

### The P2MR prototype

Full note with every caveat: [`docs/FINDINGS-2026-12-07-arm64.md`](docs/FINDINGS-2026-12-07-arm64.md).

- The documented liboqs build fails on arm64. Four extra cmake flags fix it, and a patch is in
  [`contrib/upstream/`](contrib/upstream/bitcoin-pq-softfork/).
- The prototype's Core tests, functional tests and BIP-360 vectors pass on macOS arm64.
- Fair weights with the prototype's own bench, unchanged, random signatures, median of 7 runs. For
  SLH-DSA the worst single run is in brackets:

  | platform | ML-DSA-44 (150) | SLH-DSA-SHA2-128s (1100) | Falcon-512 (100) |
  |---|---|---|---|
  | Apple M5 Max, macOS, clang 21 | 105 | 989 (1044) | 81 |
  | Apple M5 Max, Linux, GCC 14 | 113 | 1028 (1107) | 68 |
  | Intel Xeon 6975P-C, GCC 13 | 121 | 901-916 (968) | 60 |
  | Intel Xeon Platinum 8370C, GCC 13 | 119 | 749-751 (807) | 56 |
  | AMD EPYC 7763, GCC 13 | 123 | 710-751 (760) | 58 |
  | AMD EPYC 9V45, GCC 13 | 119 | 641-657 (690) | 57 |

  The x86 rows are GitHub-hosted runners, two sets of 7 runs each. Data is under
  [`results/`](results/), one directory per CPU. SLH-DSA is the only scheme near its weight, and one
  run on the M5 under Linux was over it.
- A signer can search for SLH-DSA signatures that cost more to verify. One found in 8 core-minutes
  costs 2,634 SHA-256 compressions against about 2,194 for a random one. By the prototype's metric it
  measures 1162 on the M5 under macOS, 1239 under Linux, 1093 on the Xeon 6975P-C and 862 on the
  EPYC 7763. [`contrib/slh-ground-sigs/`](contrib/slh-ground-sigs/) times the same signatures on
  any machine with one command.
- That metric times one Schnorr signature in a loop, and libsecp256k1 takes 5-12% longer on 1,024
  different signatures than on one repeated (`tools/secp/schnorr_pool_bench.c`). SLH-DSA gains
  nothing from repetition (`tools/slh/slh_pool.c`). Against different Schnorr signatures the same
  signature comes to about 1045, 1104, 1026 and 820. A worst-case mixed block validates 0.5-1.4%
  faster than Taproot's worst case on the M5
  ([`slh_grinding.md`](results/arm64-apple-m5-max-darwin/slh_grinding.md)). So 1100 holds, with
  almost no margin on one of four setups.
- 1-in and 2-in transaction weights for each scheme, with serialized transactions.
- About 126 million fuzz inputs over 18 core-hours under ASan and UBSan found no memory-safety bug.
  They found one undefined-behaviour report in liboqs 0.16.0's ML-DSA path (fixed upstream in
  0.17.0-rc1), and two prototype flags that break an assumption in one of Core's fuzz harnesses
  ([`fuzz.md`](results/arm64-apple-m5-max-darwin/fuzz.md)).

### P-521, P-384, secp384k1 and SQIsign under the CHECKSIGMUX budget

Full note: [`docs/FINDINGS-2026-12-08-p521.md`](docs/FINDINGS-2026-12-08-p521.md). Fair cost of
verify plus key parse, and the budget a single-key leaf gets at tree depth 0 and 1:

| scheme, implementation | M5 Max | x86 (Xeon 6975P-C, EPYC 7763, EPYC 9V45) | budget | fits? |
|---|---|---|---|---|
| P-521, best library (OpenSSL nistp, AWS-LC) | 587 | 530, 536, 489 | 258 / 290 | no |
| P-521, dedicated verifier (`tools/p521/fast/`) | 204 | 235, 230, 241 | 258 / 290 | yes |
| P-384, best library (AWS-LC) | 386 | 328, 309, 290 | 204 / 236 | no |
| P-384, dedicated verifier (`tools/p384/fast/`) | 150 | 199, 232, not run | 204 / 236 | yes on the M5 and Xeon; depth 1 only on the EPYC 7763 |
| secp384k1, [callebtc/secp384k1](https://github.com/callebtc/secp384k1) | 135 | 142, 144, 145 | 203 / 235 | yes |
| SQIsign, standard format | 6200-7800 | 5400-5900 | 375 | no, 15-21x over |

- With off-the-shelf libraries a P-521 check costs 10-12 BIP-340 checks, 5.2-6.0x per byte, and a
  single-key leaf cannot pay for it. P-384 with the same libraries is no cheaper per byte.
- A verifier written for the job changes that. The two dedicated verifiers are variable-time,
  verification-only C (with an arm64 NEON path, and for P-521 an x86-64 assembly path), and cost
  2.0-2.3x BIP-340 per byte for P-521 and 2.0-3.1x for P-384. Each is differential-tested against
  OpenSSL on 100,000 valid and 100,000 mutated signatures plus edge cases, in CI on the real CPU
  before it is timed.
- They were written by an AI agent and reviewed by other AI agents, not by a cryptographer. They are
  measurement tools that show what is achievable, not consensus code.
- Hybrid SHRINCS + P-521 leaves fit even with library P-521, because the SHRINCS signature brings its
  own bytes.
- All of these numbers divide by one repeated Schnorr signature. Library costs are 5-10% lower
  against different signatures; the dedicated verifiers also gain from repetition, so theirs barely
  move.

Not yet measured: slower ARM cores (Raspberry Pi), bare-metal x86, an x86 assembly path for P-384.

## Layout

| path | what |
|---|---|
| `scripts/` | build, bench, summary, Core test, SLH-DSA grinding, fuzzing and report tools |
| `tools/slh/` | SLH-DSA compression counter, grinder, timer, and a Core bench patch |
| `tools/fuzz/` | extra fuzz target patch, standalone liboqs fuzzer, UBSan suppression |
| `tools/p521/` | P-521 verify bench (OpenSSL, AWS-LC, BoringSSL) timed against libsecp256k1 Schnorr; `fast/` is the dedicated verifier with its differential test |
| `tools/p384/fast/` | dedicated P-384 verifier, differential test and pool bench |
| `tools/secp384k1/` | bench for callebtc/secp384k1 |
| `tools/secp/` | BIP-340 over one repeated signature against pools of different ones |
| `tools/iso/` | SQIsign verify bench (reference C, sqisign-rs) timed against libsecp256k1 Schnorr |
| `tests/` | unit tests for the scripts (`python3 -m unittest discover -s tests`) and a Core functional test for transaction weights |
| `contrib/` | material for other people: the ground-signature timing kit, and patches for the prototype in `contrib/upstream/` with the logs that verify them |
| `results/<host_id>/` | raw data, the build manifest and generated summaries per machine |
| `docs/` | design, findings, and the two AI reviews in `docs/reviews/` |

The prototype's own `tools/pq_verify_bench.cpp` runs unchanged at a pinned
commit. This repo builds it and parses its output. See `docs/DESIGN.md`.

## How this was made

The scripts and notes were written with AI coding assistants (Claude), and two
other models reviewed them (`docs/reviews/`). The dedicated P-521 and P-384
verifiers were written by Gemini and reviewed by separate Claude agents that did
not see its conclusions. Every number in the results comes from a committed
script and was rerun before publishing. Treat this as measurement and tooling
for review, not as a proposal.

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
builds, the differential tests of the dedicated verifiers, the repeated-signature checks, then two sets of
the PQ verify bench, the SLH-DSA ground-signature kit and the P-521, P-384 and secp384k1 benches. Results go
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
