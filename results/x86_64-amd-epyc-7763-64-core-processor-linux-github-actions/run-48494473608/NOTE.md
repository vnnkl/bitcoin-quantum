# x86_64 on a GitHub-hosted runner: AMD EPYC 7763, 2026-12-08

Question: how do the PQ fair weights, the ground SLH-DSA signatures and the P-521 cost look on
x86_64, the platform most nodes run?

## Setup

Commit hashes here were updated after a history rewrite on 2026-12-09 that removed a local path
from an older commit. The trees are unchanged. The Actions runs were deleted in the same rewrite, so the files here are the record.

- Run: Actions run 48056527603 (deleted in the 2026-12-09 history rewrite), workflow
  `.github/workflows/x86-bench.yml` at `e522555`, which runs `scripts/ci_bench.sh`.
- Runner: GitHub-hosted `ubuntu-24.04` (image 20261129.29.1), a shared Azure VM with 2 vCPUs of an
  AMD EPYC 7763 (Zen 3). Not bare metal and not Intel. `runner.txt` has the full `lscpu`.
- Compiler: GCC 13.3.0 (Ubuntu 24.04). Same pinned sources as the other platforms.
- Two sets, each with 7 runs of the verify bench, 7 rounds of the ground-signature kit and 7 runs of
  the P-521 bench. 1-minute load average 1.1-2.5 during the runs.
- Two earlier attempts failed before measuring anything, on harness bugs fixed in `5ef9f9e` and
  `e522555`. An earlier attempt landed on an EPYC 9V74, so the runner CPU varies between runs.

## Results

Measured. Fair weight median [min..max] over 7 runs, strict variant (`SUMMARY.md`, `SUMMARY_rerun.md`).

| scheme | assigned | set 1 | set 2 | M5 macOS (for comparison) |
|---|---|---|---|---|
| ML-DSA-44 | 150 | 122.9 [122.4..126.3] | 122.6 [121.5..123.3] | 104.6 |
| SLH-DSA-SHA2-128s | 1100 | 707.8 [670.9..725.5] | 709.4 [687.2..766.4] | 988.6 |
| Falcon-512 | 100 | 58.0 [57.5..61.3] | 57.8 [56.9..60.5] | 81.1 |

Every verdict is OK. Ground signatures (`slh_ground_kit/`): ground_L2 (2634 compressions) measures
854.7 and 853.8, against 1159 on macOS and 1235 under Linux on the M5. That is 22% under 1100.

P-521 (`p521.md`, `p521_rerun.md`): with AWS-LC, the fastest library here, a check plus key parse
costs 535 (Schnorr core) to 568 (ECDSA) units. The two sets agree within 0.5%.

## Rerun on the public repository, 2026-12-09

[run 48200956333](https://github.com/vnnkl/bitcoin-quantum/actions/runs/48200956333) ran the full workflow (`benches: pq iso`) at `1617ccf`, after the repository went public. It landed
on an AMD EPYC 7763 again, now with 4 vCPUs. Its files are in [`run-48200956333/`](run-48200956333/).

Measured, two sets of 7 runs each:

- PQ verify, strict: ML-DSA-44 122.8 / 122.8, SLH-DSA 730.9 / 726.1 (max 755.1), Falcon-512 57.9 / 58.0.
  Every verdict is OK. SLH-DSA is about 3% above the first run; the others agree within 0.2%.
- Ground signature ground_L2: 851.7 / 853.0, against 854.7 / 853.8.
- P-521 with AWS-LC: 535.5 / 535.7 (Schnorr core + parse) and 568.9 / 572.1 (ECDSA + parse). The
  first run gave 535.5 and 567.6.
- SQIsign, not measured in the first run: 5483 (C) and 5650 (sqisign-rs) standard, 14564 and 36710
  for dimension 4 with and without the speedups (`iso.md`).

## Reading it

- Measured: BIP-340 verify takes about 41 µs here (with key parse), against 14 µs on the M5. Every
  operation is slower in µs, but the ratios are what count.
- Measured: relative to BIP-340, SLH-DSA and Falcon are cheaper on this x86 than on the M5, and
  ML-DSA is dearer. The Arm setups remain the binding platform for SLH-DSA's 1100.
- Inferred: a shared 2-vCPU VM adds noise, but the per-process ratios were stable: the SLH-DSA
  spread stays within 9% of its median, the P-521 spread within 2%.
