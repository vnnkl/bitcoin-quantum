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
  "scheme": "ML-DSA-44" | "SLH-DSA-SHA2-128s" | "Falcon-512",
  "verify_us": 24.7,
  "schnorr_us": 11.8,
  "fair_weight": 104,
  "assigned_weight": 150,
  "ok": true,
  "platform": {"os": "...", "arch": "...", "cpu": "...", "cc": "...",
               "liboqs_commit": "...", "secp_commit": "...", "prototype_commit": "..."}
}
```

`variant`:
- `strict`: liboqs built with every CPU extension forced off
  (`OQS_USE_ARM_*_INSTRUCTIONS=OFF`, no aarch64/avx2 algorithm variants). This
  is the build the prototype's consensus guard intends to accept.
- `native`: the prototype's documented flags unchanged. On arm64 this enables
  the aarch64 ML-DSA and Falcon code, which the prototype's `#error` guard
  rejects. Measured only to show the size of the gap.

Assigned weights live in one table in the summarizer (single source of truth).

## Modules

- `scripts/build_deps.sh`: idempotent. Clones pinned liboqs, Core v32.1 and the
  prototype; builds both liboqs variants, libsecp256k1, and the bench binaries.
- `scripts/bench_verify.py`: runs the variants interleaved N times, parses
  stdout, writes JSONL, and exits non-zero on any `ok=0`.
- `scripts/summarize.py`: pure function from JSONL to a markdown table (median,
  min, max fair weight; margin vs assigned). Verdict per scheme is `OK`,
  `VIOLATION` (max fair weight > assigned) or `INCONCLUSIVE` (fewer than 5
  runs, any failed verify, or missing scheme).

## Controls (rerun before trusting results)

`tests/` feeds the summarizer seeded inputs: one fixture over the assigned
weight must yield `VIOLATION`, one with 2 runs must yield `INCONCLUSIVE`, and
one with `ok: false` must yield `INCONCLUSIVE`.

## Out of scope for this unit

Full patched-Core build on macOS, worst-case block bench, and the 1-in/2-in
transaction weight artifacts. Those are the next units.
