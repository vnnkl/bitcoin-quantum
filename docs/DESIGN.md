# pq-bench design

## Goal

Make the post-quantum signature costs in DarkincStudio/bitcoin-pq-softfork
reproducible on any machine, and test one claim: the prototype's validation
weights (ML-DSA-44 150, SLH-DSA-SHA2-128s 1100, Falcon-512 100, derived on one
x86 Debian host) are at least the fair weight on every platform we measure.
Fair weight = 50 × verify_us(PQ) ÷ verify_us(BIP340 Schnorr), matching the
tapscript budget of 50 WU per signature check.

## Chosen shape (A): upstream bench unchanged, thin driver

We run `tools/pq_verify_bench.cpp` from the pinned prototype commit unchanged,
and only parse what it prints. The numbers stay directly comparable with the
author's published x86 output, and there is less for a reviewer to audit.

Rejected (B): writing our own C++ bench that emits JSON. It would need its own
review, and its numbers could differ from upstream's for reasons that have
nothing to do with the platform.

## Data shape

One JSONL record per (run, variant, scheme) in `results/<host_id>/verify.jsonl`:

```
{
  "schema": 1,
  "host_id": "<arch>-<cpu-slug>-<os>",
  "run": 3,
  "variant": "strict" | "native",
  "order": 0 | 1,
  "scale": 2,
  "scheme": "ML-DSA-44" | "SLH-DSA-SHA2-128s" | "Falcon-512",
  "verify_us": 24.7,
  "schnorr_us": 11.8,
  "fair_weight": 104,
  "assigned_weight": 150,
  "ok": true,
  "platform": {"os": "...", "os_version": "...", "arch": "...", "cpu": "...", "cc": "...", "liboqs_version": "...",
               "liboqs_commit": "...", "secp_commit": "...", "prototype_commit": "...",
               "manifest_sha256": "...", "bench_sha256": {"strict": "...", "native": "..."}}
}
```

`host_id` on Linux takes the CPU name from `/proc/cpuinfo` `model name`, else `/proc/device-tree/model`, else
`lscpu` `Model name` (`-` counts as missing), else the `CPU part` ids of common Arm cores
(Cortex-A53/A55/A72/A76, Neoverse-N1/V1/N2/V2), else the `CPU implementer` (Arm, Apple). `--host-id` overrides it
for VM guests that hide the CPU model.
`os_version` is `platform.mac_ver()` on macOS and `/etc/os-release` `PRETTY_NAME` on Linux.

`order` is the variant's position within its run (0 first, 1 second). Odd runs go strict then native, even runs
native then strict. `cc` and the three commits come from `build/manifest.json`, not from the current checkout.
`scale` is the bench iteration scale the run used (argument 1 of the bench binary).
Records from before `order`, `scale` and the manifest fields existed still validate.

`variant`:
- `strict`: liboqs built with every CPU extension forced off
  (`OQS_USE_ARM_*_INSTRUCTIONS=OFF`, no aarch64/avx2 algorithm variants). This
  is the build the prototype's consensus guard intends to accept.
- `native`: the prototype's documented flags unchanged. On arm64 this enables
  the aarch64 ML-DSA and Falcon code, which the prototype's `#error` guard
  rejects. Measured only to show the size of the gap. Informational: only `strict` drives the summarizer's
  exit code.

Assigned weights live in one table in the summarizer (single source of truth).

## Modules

- `scripts/build_deps.sh`: idempotent. Clones pinned liboqs, Core v32.1 and the
  prototype (into a staging dir, renamed into place after the commit checks out),
  refuses dirty sources, builds both liboqs variants, libsecp256k1, and the bench
  binaries, and writes `build/manifest.json` (including the effective libsecp256k1 cmake settings, which mirror
  Core's own `cmake/secp256k1.cmake`). The strict liboqs header is checked after the build for any CPU-extension,
  arch-variant, distribution-build or OpenSSL define. An artifact is reused only when the
  manifest's recorded inputs match and its hash still matches.
- `scripts/manifest.py`: manifest bookkeeping for the build script, and the
  loader/hash check `bench_verify.py` uses.
- `scripts/bench_verify.py`: verifies the bench binaries against the manifest,
  runs the variants N times in alternating order, parses stdout (exactly one
  schnorr line, one liboqs line, one line per scheme, finite positive timings),
  writes JSONL, and exits non-zero on any `ok=0`.
- `scripts/summarize.py`: validates the dataset, then a pure function from JSONL
  to a markdown table (median, min, max recomputed fair weight; margin vs
  assigned). The fair weight is recomputed from the timings, each +/-0.005 us.
  Verdict per scheme is `OK`, `VIOLATION` (some run's interval entirely above
  assigned) or `INCONCLUSIVE` (fewer than 5 runs, any failed verify, missing
  scheme, or an interval straddling assigned). Invalid data exits 3. Only the `strict` variant decides the exit code.

## Controls (rerun before trusting results)

`tests/` feeds the summarizer seeded inputs: one fixture over the assigned
weight must yield `VIOLATION`, one with 2 runs must yield `INCONCLUSIVE`, and
one with `ok: false` must yield `INCONCLUSIVE`, a run whose rounding interval
straddles the assigned weight must yield `INCONCLUSIVE`, and malformed datasets
(wrong types, mixed hosts, duplicate rows, a fair weight that disagrees with
the timings) must exit 3.

## Later units

This document covers the standalone verify bench. Later units built on it:

- Core tests on the patched tree: `scripts/run_core_tests.sh`.
- Recipe check, Core's libsecp256k1 at scale 1 vs standalone at scale 2:
  `scripts/matched_recipe.sh`.
- 1-in/2-in transaction weights: `tests/functional/pq_tx_weights.py`.
- SLH-DSA signature grinding, standalone and in Core:
  `results/<host_id>/slh_grinding.md` describes the method and tools.
- P-521 vs BIP-340 verify cost and the CHECKSIGMUX sigops budget: `scripts/build_p521.sh` (own
  manifest in `build/p521/`), `tools/p521/p521_bench.c`, `scripts/bench_p521.py`, `scripts/p521_report.py`,
  `scripts/p521_budget.py`. Written up in `docs/FINDINGS-2026-12-08-p521.md`.
- SQIsign verify cost on the same scale: `scripts/build_iso.sh` (own manifest in `build/iso/`), `tools/iso/`
  (C bench against the reference implementation, Rust bench against sqisign-rs), `scripts/bench_iso.py`.
  Written up in the same note.
- P-384 and secp384k1 on the same scale: `scripts/curves.py` holds one entry per curve (operation names,
  implementations, key and signature sizes), and the P-521 build, bench, report and budget scripts read it.
  `scripts/bench_p521.py --curve p384` or `--curve secp384k1` selects the curve. The secp384k1 bench is
  `tools/secp384k1/secp384k1_bench.c`.
- Dedicated verifiers, variable-time and verification-only: `tools/p521/fast/` (portable C, an arm64 NEON
  path, and an x86-64 assembly path in `p521_fast_x86.S`) and `tools/p384/fast/`. Each directory has its own
  bench and a differential test against OpenSSL (`test_p521_fast.c`, `test_p384_fast.c`). They run as the
  implementations `fast`, `fast-portable` and `fast-x86` of the curve benches.
- Baseline check, one repeated signature against a pool of different ones: `tools/secp/schnorr_pool_bench.c`
  for BIP-340, `tools/slh/slh_pool.c` for SLH-DSA, `tools/p384/fast/p384_pool_bench.c` for the P-384 verifier.
- SLH-DSA ground-signature kit for other machines: `contrib/slh-ground-sigs/` (`run.sh` builds and times,
  `table.awk` prints the table).
- x86-64 runs: `.github/workflows/x86-bench.yml` runs `scripts/ci_bench.sh` on a GitHub-hosted runner and
  uploads the results, which are committed under `results/<host_id>/run-<run id>/`. GitHub picks the CPU.
