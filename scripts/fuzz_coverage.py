#!/usr/bin/env python3
"""Edge coverage of a corpus, grouped by the code the PQ campaign is about.

Replays the corpus once (-runs=0 -print_coverage=1) and sums libFuzzer's per-function
"edges: covered/total" by group. Totals count every instrumented function in the group's
files, including key generation and signing code that no verify path reaches, so compare
covered edges between corpora rather than reading the percentage as reachable coverage.

    python3 scripts/fuzz_coverage.py <fuzz binary> <target> <corpus dir>... [--empty]
"""
import os
import re
import subprocess
import sys
import tempfile

FUNC = re.compile(r"^(?:UN)?COVERED_FUNC: hits: \d+ edges: (\d+)/(\d+) (.*) ([^ ]+):\d+$")

MLDSA_FILES = {"packing.c", "poly.c", "poly_kl.c", "polyvec.c", "polyvec_lazy.c", "ct.c", "sig_ml_dsa_44.c"}
FALCON_FILES = {"codec.c", "fft.c", "fpr.c", "vrfy.c", "pqclean.c", "sig_falcon_padded_512.c"}
SLH_FILES = {"slh_dsa.c", "slh_sha2.c", "sha2_256.c", "slh_dsa_pure_sha2_128s.c"}
# Functions the prototype added (interpreter, sigcache, pqsig.cpp), listed one by one.
PQ_FUNCS = re.compile(r"^(?:\(anonymous namespace\)::)?(EvalChecksigPQ|CheckPQLargeElementUse|ComputeP2MRMerkleRoot|PQVerify|"
                      r"GenericTransactionSignatureChecker<[^>]*>::CheckPQSignature|"
                      r"CachingTransactionSignatureChecker::VerifyPQSignature|SignatureCache::ComputeEntryPQ)\b")
KECCAK_FILES = {"sha3.c", "sha3x4.c", "xkcp_sha3.c", "xkcp_sha3x4.c", "KeccakP-1600-opt64.c",
                "KeccakP-1600-times4-on1.c", "fips202.c", "fips202x4.c"}


def group(file, func):
    if file == "pqsig.cpp":  # src/script/pqsig.cpp; the harness src/test/fuzz/pqsig.cpp has the same basename
        return "prototype script/pqsig.cpp" if re.search(r"GetPQSchemeInfo|PQSchemeFromOpcode|PQVerify|GetOQS", func) else None
    if file == "interpreter.cpp":
        return "Core+prototype interpreter.cpp"
    if file == "sigcache.cpp":
        return "Core+prototype sigcache.cpp"
    if file in MLDSA_FILES or (file == "sign.c" and "MLDSA" in func):
        return "liboqs ML-DSA-44"
    if file in FALCON_FILES or (file == "common.c" and "FALCON" in func):
        return "liboqs Falcon-512 (verify files)"
    if file in SLH_FILES:
        return "liboqs SLH-DSA (slh_dsa_c)"
    if file in KECCAK_FILES:
        return "liboqs SHA-3/SHAKE"
    return None


def coverage(binary, target, dirs):
    env = {**os.environ, "FUZZ": target, "UBSAN_OPTIONS": "halt_on_error=0:print_summary=0", "ASAN_OPTIONS": "detect_leaks=0"}
    out = subprocess.run([binary, "-runs=0", "-print_coverage=1", *dirs], env=env, capture_output=True,
                         text=True, errors="replace").stderr
    sums, funcs, cov = {}, {}, None
    for line in out.splitlines():
        m = FUNC.match(line)
        if m:
            f = PQ_FUNCS.match(m.group(3))
            if f:
                c, t = funcs.get(f.group(1), (0, 0))
                funcs[f.group(1)] = (c + int(m.group(1)), t + int(m.group(2)))
            g = group(m.group(4), m.group(3))
            if g:
                c, t = sums.get(g, (0, 0))
                sums[g] = (c + int(m.group(1)), t + int(m.group(2)))
        elif " DONE " in line or line.startswith("#") and "DONE" in line:
            cov = re.search(r"cov: (\d+) ft: (\d+)", line)
    if cov is None:
        raise SystemExit(f"no DONE line for {target}:\n{out[-2000:]}")
    return int(cov.group(1)), int(cov.group(2)), sums, funcs


def main(argv):
    if len(argv) < 4:
        raise SystemExit(__doc__)
    binary, target, dirs = argv[1], argv[2], argv[3:]
    with tempfile.TemporaryDirectory() as empty:
        if dirs == ["--empty"]:
            dirs = [empty]
        cov, ft, sums, funcs = coverage(binary, target, dirs)
    print(f"{target}\tcov {cov}\tft {ft}")
    for g in sorted(sums):
        c, t = sums[g]
        print(f"  {g}\t{c}/{t} edges")
    for name in sorted(funcs):
        c, t = funcs[name]
        print(f"  fn {name}\t{c}/{t} edges")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
