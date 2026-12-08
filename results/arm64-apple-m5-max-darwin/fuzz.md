# Sanitizer and libFuzzer campaign (arm64, Apple M5 Max), 2026-12-07

Host: Apple M5 Max (18 cores, shared), macOS 27.0.1, Homebrew clang 23.1.7.
Prototype `486de72` (patches 0001-0005) on Bitcoin Core v32.1 (`f0de87f`),
liboqs 0.16.0 (`5a1a854`). The patched tree's diff hash
(`a9fddf0a…0d64`, `fuzz/prototype_tree_diff.sha256`) equals that of
`build/core-pq`, so this is the same code the other findings measured. Each
claim is labelled measured or inferred.

## Result

No memory-safety error, leak, timeout or nondeterminism was found in the PQ
wrapper, the three liboqs verifiers or P2MR script validation. That is about 126
million inputs over 17.9 core-hours under ASan+UBSan, and 30 million under
MSan (measured). Three findings, none of them a consensus bug:

| # | what | where | class |
|---|---|---|---|
| F1 | UBSan `-fsanitize=function` on every ML-DSA-44 verify | liboqs `xkcp_sha3x4.c:144` | liboqs bug (UB, benign on this ABI), already fixed upstream after 0.16.0 |
| F2 | `script_flags` assert: removing `P2MR` flips a valid spend to invalid | prototype `interpreter.cpp:2175` | prototype design, breaks a Core harness invariant |
| F3 | `script_flags` assert: removing `P2MR_PQSIG` flips a valid spend to invalid | prototype `interpreter.cpp:2010` | harness artifact, inherent to OP_SUCCESS soft forks |

The fuzzer reported F1 on its first input. F2 and F3 came from reading the
`script_flags` harness against the prototype's flag handling, and are confirmed
by reproducers. Two hours of fuzzing on 2 cores did not find them.

## Build

`scripts/build_fuzz.sh` (idempotent, writes `build/fuzz/manifest.json`, copied to
`fuzz/build-manifest.json`):

- liboqs: the strict flags of `scripts/build_deps.sh` plus
  `-fsanitize=address,undefined,fuzzer-no-link -fno-omit-frame-pointer -g`.
  The strict header check passes.
- Core: a copy of v32.1, then `git apply` of patches 0001-0005, then
  `tools/fuzz/core/pqsig_malleate.patch`. Configured with
  `-DBUILD_FOR_FUZZING=ON -DSANITIZERS=address,fuzzer,undefined`
  `-ftrivial-auto-var-init=pattern` (Core's `libfuzzer` preset), RelWithDebInfo,
  wallet, IPC, ZMQ and USDT off.
- UBSan runs with Core's `test/sanitizer_suppressions/ubsan` plus one line for
  F1 (`tools/fuzz/ubsan_liboqs.supp`), `halt_on_error=1`.
- MSan (`scripts/fuzz_msan_linux.sh`): Ubuntu 24.04 arm64 container (OrbStack),
  clang 18.1.3, strict liboqs with `-fsanitize=memory
  -fsanitize-memory-track-origins=2`, and a plain C harness
  `tools/fuzz/oqs_verify_fuzz.c` (scheme, 32-byte msg, pk, sig). Only liboqs is
  covered. Core under MSan would need an instrumented libc++, and that was not
  done.

## Targets and seeds

- `pqsig_verify`, `p2mr_script`: the prototype's own targets.
- `pqsig_malleate` (new, `tools/fuzz/core/pqsig_malleate.patch`, 95 lines): one
  valid triple per scheme from a seeded RNG. The input XORs bytes into the
  message, key or signature. `PQVerify` and the signature cache
  (`CachingTransactionSignatureChecker::VerifyPQSignature`) must accept exactly
  the unedited triple. This catches forgeries for another message and second
  encodings, which the determinism-only `pqsig_verify` cannot.
- Core: `script_flags`, `script`, `script_interpreter`, `signature_checker`,
  `script_sigcache`, `eval_script`.

Seeds come from `scripts/fuzz_seeds.py`, which uses the patched tree's functional
test framework and liboqs with a seeded RNG, so it is reproducible.
`scripts/fdp_writer.py` lays out the bytes so that `FuzzedDataProvider` reads
back the intended values (round-trip tests in `tests/test_fdp_writer.py`).

- `pqsig_verify`: 24 inputs, 4 valid triples per scheme, exact and sized paths.
- `p2mr_script`: 20 valid spends. Per scheme: CHECKSIG with sighash default,
  ALL, NONE and SINGLE|ACP; CHECKSIGVERIFY; empty signature + NOT. Two 2-of-3
  leaves mix all three schemes. Tree depth is 1-3, some spends have an annex.
- `script_flags`: 20 two-input transactions built from the same leaves.
- Measured: all 40 P2MR seeds are valid. A breakpoint in lldb on the harness's
  valid-spend branch is hit for every `p2mr_script` seed, and for both inputs of
  every `script_flags` seed (`fuzz/coverage/seed-validity.txt`).

## Coverage

`scripts/fuzz_coverage.py` replays a corpus with `-print_coverage=1` and adds up
edges by group. Totals include keygen and signing code that verify never
reaches, so compare covered counts, not percentages. Measured, covered edges,
from `fuzz/coverage/`:

| corpus | ML-DSA-44 | Falcon-512 | SLH-DSA | SHA-3 | interpreter.cpp |
|---|---|---|---|---|---|
| pqsig_verify, empty input | 0 | 0 | 0 | 0 | – |
| pqsig_verify, 5 min unseeded | 39 | 16 | 420 | 0 | – |
| pqsig_verify, seeds only | 199 | 104 | 420 | 504 | – |
| pqsig_verify, final | 259 | 122 | 421 | 504 | – |
| p2mr_script, 5 min unseeded | 0 | 0 | 0 | 0 | 588 |
| p2mr_script, final | 259 | 122 | 421 | 504 | 727 |
| script_flags, 5 min unseeded | 0 | 0 | 0 | 0 | 630 |
| script_flags, final | 258 | 115 | 421 | 504 | 969 |
| pqsig_malleate, final | 243 | 103 | 405 | 502 | 1 |

- Without seeds, neither script target reaches any liboqs code, and
  `pqsig_verify` stops at ML-DSA and Falcon's early rejects (measured). SLH-DSA
  has no early reject, so any input of the right size runs the full verify.
- Inferred: verifier coverage saturates right after seeding. The verify paths
  are mostly straight-line, and the branches left are reject paths.
- Prototype functions (final, covered/total edges): `p2mr_script` reaches
  `CheckPQLargeElementUse` 55/80, `EvalChecksigPQ` 13/26, `CheckPQSignature`
  12/28 and `ComputeP2MRMerkleRoot` 5/9. `script_flags` reaches
  `CheckPQLargeElementUse` only 3/80. `pqsig_malleate` reaches the cache's
  `VerifyPQSignature` 6/9.

## Campaign

All of it was on at most 8 of the 18 cores. The 1-minute load average,
including these jobs, was 5.9-17.4. Full table: `fuzz/runs.md`. Per-run
`run.txt`, `load.txt` and libFuzzer status lines are in `fuzz/runs/`.

1. Smoke, 5 min per PQ target, seeded and unseeded side by side, 1 min per Core
   target. Nothing found.
2. Long, 2 h. The three expensive PQ targets got 2 cores each, `pqsig_malleate`
   got 1, and the five Core targets shared 1 core for 24 min each. The weighting
   follows the question: the PQ code is new, and the Core targets reach none of
   the prototype's PQ functions (measured, below).
3. Leaks, 15 min per PQ target with `detect_leaks=1` (off by default on macOS,
   but it works there, measured). One suppression, `fuzzer::StartRssThread`, is
   libFuzzer's own unfreed thread object.
4. MSan, 30 min, 4 jobs, run beside phase 3.

Execs are summed over all phases, including the unseeded smoke runs.

| target | wall (cores) | execs | crashes |
|---|---|---|---|
| p2mr_script | 2 h 01 m (2) + 5 min (1) seeded + 5 min (1) unseeded + 15 min (1) | 37.0 M | 0 |
| script_flags | same | 31.7 M | 0 |
| pqsig_verify | same | 25.5 M | 0 |
| pqsig_malleate | 2 h 02 m (1) + 5 min + 15 min | 8.9 M | 0 |
| eval_script, script, script_interpreter, signature_checker | 24 min + 1 min (1) | 5.1-6.1 M each | 0 |
| script_sigcache | 24 min + 1 min (1) | 0.8 M | 0 |
| oqs_verify (MSan, Linux) | 30 min (4) | 30.2 M | 0 |

## Findings

**F1, liboqs, UB.** `KeccakP1600times4_ExtractBytes` is declared
`(const void *states, ...)` in `KeccakP-1600-times4-SnP.h:71` and called through
that type (`xkcp_dispatch.h:76`). It is defined as `(void *states, ...)` in
`PlSnP-Fallback.inc:213`. Calling a function through an incompatible pointer
type is undefined in C. `-fsanitize=function` reports it on every ML-DSA-44
verify (`polyvec_matrix_expand_eager` → `keccak_x4_inc_squeeze`).

- Inferred: harmless on arm64 and x86-64, because the qualifier does not change
  the calling convention. A build with clang CFI (`-fsanitize=cfi-icall`) would
  probably trap on every ML-DSA verify.
- Repro: `UBSAN_OPTIONS=halt_on_error=1 FUZZ=pqsig_verify fuzz fuzz/repro/pqsig_verify-mldsa-valid`.
- Already known upstream: reported as liboqs issue [#2644](https://github.com/open-quantum-safe/liboqs/issues/2644) (2026-10-23) and fixed by PR [#2652](https://github.com/open-quantum-safe/liboqs/pull/2652). The fix is in 0.17.0-rc1. The 0.16.0 release the prototype pins still has it.

**F2, prototype design.** Core's `script_flags` target asserts that removing
flags from a passing spend keeps it passing. Taproot respects this. Without
`SCRIPT_VERIFY_TAPROOT`, a v1 program returns success before any DISCOURAGE
check (`interpreter.cpp:2132`). P2MR without `SCRIPT_VERIFY_P2MR` checks
`DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` first (`interpreter.cpp:2175`).

- Measured: a valid P2MR spend under `P2SH|WITNESS|P2MR|P2MR_PQSIG|DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`
  with `P2MR` removed hits `script_flags.cpp:77`.
- Inferred: this is deliberate. The prototype's `validation.cpp` comment relies
  on it to keep v2 spends non-standard before activation. Only policy flags are
  involved, so consensus is unaffected. The cost is that Core's `script_flags`
  target cannot hold a corpus of valid P2MR spends without crashing on this.
- Repro: `FUZZ=script_flags fuzz fuzz/repro/script_flags-remove-p2mr` (159 bytes,
  leaf `OP_1`).

**F3, harness artifact.** Same assert. `P2MR_PQSIG` turns OP_SUCCESS 0xd0-0xd8
into checks, and `DISCOURAGE_OP_SUCCESS` rejects those bytes when the flag is
off. Removing `P2MR_PQSIG` from a passing spend whose leaf merely contains a PQ
opcode makes it fail (measured, `fuzz/repro/script_flags-remove-pqsig`, leaf
`0 IF CHECKMLSIG ENDIF 1`). Inferred: any soft fork that redefines OP_SUCCESS
under a policy that discourages it does the same. The invariant is the
harness's, not a rule of the prototype.

## Shallow targets

- `pqsig_verify` checks only determinism and size rejection, so it cannot see a
  wrong accept. Unseeded, it barely enters ML-DSA and Falcon. `pqsig_malleate`
  was added for the oracle, and seeds fix the depth.
- `p2mr_script` and `script_flags` never reach a PQ verifier unseeded (measured,
  0 edges). `script_flags` hardly touches the large-element rule (3/80 edges).
  `p2mr_script` gets 55/80.
- `script_sigcache` never calls the PQ cache path (0 edges). `pqsig_malleate`
  covers it.
- `signature_checker`, `eval_script`, `script_interpreter` and `script` reach
  none of the prototype's PQ functions (measured). `eval_script` runs only
  BASE and WITNESS_V0, where the PQ opcodes are plain bad opcodes. They test
  Core's code, not the prototype's.
- `oqs_verify` (MSan) skips inputs shorter than the scheme's sizes.

## Not done

- MSan on Core and the prototype wrapper (needs an instrumented libc++), and
  `-fsanitize=integer` (liboqs relies on unsigned wraparound).
- No positive control that MSan fires in this container setup.
- No x86-64 run. Core's qa-assets corpora were not used.
- Core calls macOS fuzzing unsupported. It built and ran here without issues.

## Rerun

    VENDOR_DIR=<checkout>/vendor scripts/build_fuzz.sh
    PQ_LIBOQS=<checkout>/build/oqs-install-shared/lib/liboqs.dylib \
      python3 scripts/fuzz_seeds.py --core build/fuzz/core --out build/fuzz/seeds
    scripts/fuzz_campaign.sh smoke
    LONG_SECONDS=7200 scripts/fuzz_campaign.sh long
    scripts/fuzz_campaign.sh leaks &
    VENDOR_DIR=<checkout>/vendor scripts/fuzz_msan_linux.sh build/fuzz/seeds/oqs_verify build/fuzz/msan 1800 4
    python3 scripts/fuzz_report.py build/fuzz/runs/*
    python3 scripts/fuzz_coverage.py build/fuzz/core/build-fuzz/bin/fuzz <target> <corpus dirs>

`fuzz/corpus/` holds merged, minimized corpora (seeds included) for
`pqsig_verify` (114 files, 0.4 MB), `pqsig_malleate` (139 files, 3 KB) and
`p2mr_script` (896 files, 1.5 MB). The `script_flags` corpus (9.2 MB merged) is
not committed. Its seeds regenerate with `fuzz_seeds.py`.
