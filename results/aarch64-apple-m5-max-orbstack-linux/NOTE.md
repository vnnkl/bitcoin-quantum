# Same chip, Linux and GCC: Apple M5 Max in an OrbStack arm64 VM, 2026-12-08

Question: do the fair weights from `results/arm64-apple-m5-max-darwin/` change when the
same chip runs Linux and GCC instead of macOS and Apple clang?

Short answer, measured: yes, by up to 16% per scheme. SLH-DSA moves up about 6%, enough
that 1 of 14 runs with a random signature measured above 1100. The ground signature that
measured 1159 on macOS measures 1235 here.

## Setup

- Hardware: the same Apple M5 Max (18 cores) as the macOS run.
- Guest: Debian 13 (trixie) arm64 in OrbStack's Linux VM, kernel 7.2.12-orbstack,
  `docker run --platform linux/arm64 debian:trixie`. `uname -m` is `aarch64`, and the
  compiler is the native `aarch64-linux-gnu-gcc-14`, so nothing is emulated.
- Compiler: GCC 14.2.0 (Debian 14.2.0-19), cmake 3.31.6, Python 3.13.5.
- Packages: only the README's `git cmake ninja-build g++ python3`.
- Sources: the same pinned commits as macOS (liboqs `5a1a854`, Core `f0de87f`, prototype
  `486de72`), mounted read-only with `VENDOR_DIR`. Build in a separate `BUILD_DIR`.
- Steps: the README's Linux path as written, `scripts/build_deps.sh` then
  `python3 scripts/bench_verify.py --runs 7 --host-id aarch64-apple-m5-max-orbstack-linux`
  then `scripts/summarize.py`. Done twice (`verify.jsonl`, `verify_rerun.jsonl`).
- Ground signatures: `contrib/slh-ground-sigs/run.sh` against this build's
  `oqs-install-strict` and `secp`, twice (`slh_ground_kit/run1`, `run2`). The kit times the
  same five signatures by sha256, with the same `slh_time.c` at the same `-O2` as the macOS
  numbers, and it needs no extra tools. This run also tests the kit on Linux and GCC.
- `manifest.json` is this build's manifest. Its sha256 matches `manifest_sha256` in both
  JSONL files.

## Host id

Inside the VM the CPU model is hidden. `/proc/cpuinfo` shows implementer `0x61` (Apple) and
part `0x000`, and `lscpu` prints `Model name: -`. Before this run the harness named the host
`aarch64-unknown-cpu-linux`, because it took `-` as a CPU name. It now treats `-` as missing,
falls back to the implementer (`aarch64-apple-linux`), and takes `--host-id` for VM guests.
This directory uses `--host-id aarch64-apple-m5-max-orbstack-linux`, so it cannot be mistaken
for `arm64-apple-m5-max-darwin` or for a bare-metal Linux run on another Apple chip.

## Verify bench, strict variant

Measured. Fair weight median [min..max] over 7 runs each.

| scheme | assigned | macOS / clang | Linux / GCC run 1 | Linux / GCC run 2 | both, 14 runs |
|---|---|---|---|---|---|
| ML-DSA-44 | 150 | 104.6 [102.1..107.8] | 113.9 [111.7..142.9] | 112.9 [112.1..114.5] | 113.3 [111.7..142.9] |
| SLH-DSA-SHA2-128s | 1100 | 988.6 [951.7..1044.4] | 1003.2 [961.7..1106.5] | 1046.5 [972.5..1069.9] | 1028.3 [961.7..1106.5] |
| Falcon-512 | 100 | 81.1 [78.6..83.1] | 68.3 [67.6..73.6] | 67.9 [67.7..68.5] | 68.2 [67.6..73.6] |

Raw medians, strict, both runs (measured): Schnorr 12.16 µs (macOS 12.13), ML-DSA-44
27.52 µs (25.60), SLH-DSA 247.72 µs (240.54), Falcon-512 16.61 µs (19.86).

- Measured: the bench's Schnorr time is the same. ML-DSA verify is about 7% slower and
  Falcon about 16% faster. The fair weights move with them: ML-DSA +8%, SLH-DSA +4%,
  Falcon -16% (medians).
- Measured: `summarize.py` gives run 1 a VIOLATION for strict SLH-DSA. Run 5 measured 1106.5
  against 1100. Run 2 is OK, max 1069.9.
- Measured: run 6 of run 1 is slow on all three schemes (ML-DSA 34.4 µs against about 27.5).
  ML-DSA's 142.9 comes from that run. Inferred: noise, probably the vCPU moving between core
  tiers. Its SLH-DSA value (1095.2) may be partly noise too.
- Inferred: run 5's 1106.5 fits a random signature about 2 sd above the mean compression
  count. Each bench process signs a fresh random message, and the bench does not record the
  count. Scaling the kit's typical signature (2199 compressions, 1033) linearly, a random
  signature exceeds 1100 above about 2341 compressions. With mean 2194 and sd 81
  (`results/arm64-apple-m5-max-darwin/slh_grinding.md`) that is about 3.5% of random
  signatures here. The same estimate on macOS gives about 0.01%.
- Native (aarch64 backends, rejected by the prototype's guard), measured medians over 14
  runs: ML-DSA 87.9, SLH-DSA 1026.0, Falcon 54.3 (macOS 75.3, 981.4, 62.7). Run 2 native
  SLH-DSA reached 1110.1. Native is informational only.

## Ground signatures

Measured with the kit. Fair weight, median over 5 rounds of k=1001, two kit runs. macOS is
`results/arm64-apple-m5-max-darwin/slh/A_sel_time_newbuild.csv` (one run, k=1001, same
signatures, same timer source).

| signature | compressions | macOS / clang | Linux / GCC run 1 [min..max] | Linux / GCC run 2 [min..max] |
|---|---|---|---|---|
| random | 2199 | 970.8 | 1032.1 [1030.7..1033.5] | 1034.2 [1031.9..1035.2] |
| ground_L0 | 2514 | 1108.1 | 1178.8 [1175.6..1181.7] | 1178.4 [1177.9..1180.1] |
| ground_L1 | 2604 | 1147.5 | 1219.4 [1218.0..1220.8] | 1220.3 [1217.5..1221.8] |
| ground_L2 | 2634 | 1158.7 | 1234.4 [1233.3..1235.8] | 1235.0 [1231.3..1236.9] |
| ground_L3 | 2604 | 1145.1 | 1220.3 [1217.8..1221.8] | 1221.0 [1219.0..1222.0] |

- Measured: every signature costs 6.3-6.6% more relative to Schnorr than on macOS. The
  ground_L2 / random ratio is the same (1.196 and 1.194 here, 1.194 on macOS).
- Measured: the two kit runs agree within 0.2%.
- Measured: all four ground signatures are above 1100 on both systems. The cheapest,
  ground_L0, is 1108 on macOS and 1178 here.
- Measured, fastest samples: SLH-DSA verify 233.6 µs (macOS 231.2), Schnorr 11.30 µs
  (macOS 11.91). Per-round medians are wider here (SLH-DSA 252 µs, Schnorr 12.19 µs) but give
  the same ratio (1035). Inferred: absolute times in the VM are less stable than on macOS,
  and the ratio is the number to compare.

## Load

Measured, 1-minute load average on the macOS host (18 cores) before and after each step:
bench run 1 5.57 → 4.78, kit run 1 5.95 → 5.95, bench run 2 6.11 → 5.60, kit run 2
5.60 → 5.72. The macOS runs were at 6-7. Inside the VM the load was 1.0-1.8, which counts
only the guest's own processes. Nothing else heavy ran during the measurements.

## Caveats

- OrbStack runs a lightweight VM. Absolute times can differ from bare-metal Linux. The
  PQ/Schnorr ratio is the robust number, and both runs and both tools agree on it.
- This run changes the OS, the compiler and adds a VM at once. It separates those from the
  CPU, but not from each other. A clang build in the same container, or bare-metal Asahi
  Linux, would split compiler from OS. Inferred, not tested: compiler codegen is the likely
  cause. ML-DSA and Falcon move in opposite directions, and the bench's Schnorr time does not
  move, which a uniform VM slowdown would not explain.
- The VM hides which core tier (6 "Super", 12 "Performance") a process ran on.
- The kit's `summary.txt` reports `cpu unknown aarch64`. It reads only `model name`, which
  this guest does not have.
- GCC prints one `-Wunused-result` warning for the prototype's unchanged
  `tools/pq_verify_bench.cpp` (unchecked `secp256k1_keypair_create`). The build succeeds.

## Rerun of the ground-signature kit with both Schnorr baselines, 2026-12-10

`slh_ground_kit_checksig/run1`, `run2`: the kit at commit `9c78817`, which times BIP-340 two
ways in one process, bare verify (the prototype's metric) and x-only parse + verify (what a
tapscript CHECKSIG does, and what the P-521 bench divides by), and reports medians. Same
container recipe as above (Debian 13, GCC 14.2.0, `scripts/build_deps.sh`), fresh build.
Guest load 0.4-1.9; on the host a separate build job was running at the same time.

Measured, ground_L2, median over 7 rounds, the two runs:

| baseline | Schnorr µs | fair weight |
|---|---|---|
| bare verify | 12.19 | 1238.3, 1239.5 |
| parse + verify | 14.40, 14.38 | 1049.4, 1051.6 |

- The bare-verify weight agrees with the 1235 above, so the earlier SLH-DSA findings stand.
- The parse + verify weight gives 0.3988 units per SHA256 compression (1050.5 / 2634). The
  P-521 reports (`p521.md`, `p521_rerun.md`) now use it in place of 0.4688, which divided by a
  Schnorr time without the key parse while the P-521 fair costs include it.

## One repeated signature against different ones, 2026-12-10

`schnorr_pool.txt`, `slh_pool.txt`: `tools/secp/schnorr_pool_bench.c` (2,001 rounds, three runs)
and `tools/slh/slh_pool.c` (256 random signatures, k = 21, three runs) in the same container
recipe, against the same `secp` and `oqs-install-strict` builds as the kit rerun above.

Measured: BIP-340 over 1,024 different signatures is 9.7-10.4% slower than the fixed one with the
key parse and 11.4-12.5% slower without it. SLH-DSA verified in turn is within 1.6% of each
signature repeated (0.984-1.007). So ground_L2's 1239 against the fixed Schnorr signature is about
1104 against different ones (inferred: 1239 / 1.122).
