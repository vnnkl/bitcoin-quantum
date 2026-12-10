#!/usr/bin/env python3
"""Run the tools/p521 bench binaries (one per P-521 implementation) N times, rotating their order per
run, and write results/<host_id>/p521.jsonl plus a p521.md summary.

Each binary times libsecp256k1 Schnorr verify in its own process, interleaved with the P-521
operations, so every fair cost (50 x t / t_schnorr) is a same-process ratio.
"""
import argparse
import json
import math
import os
import platform
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import manifest as build_manifest  # noqa: E402
import p521_report  # noqa: E402
from bench_verify import _host_id_arg, _int_in, _out_path, cpu_name, host_id, os_version  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMPLS = ("openssl", "openssl-nistp", "awslc", "boringssl", "fast", "fast-portable")
OPS = ("schnorr_bip340", "p521_ecdsa_verify", "p521_schnorr_core", "p521_parse_compressed")
FAST_OPS = ("schnorr_bip340", "p521_schnorr_core", "p521_parse_compressed")  # no ECDSA in tools/p521/fast
REQUIRED_OPS = {"fast": FAST_OPS, "fast-portable": FAST_OPS}
# Guards that each OpenSSL build really runs the P-521 code it is labelled with.
EC_METHOD = {"openssl": "generic", "openssl-nistp": "nistp521", "awslc": "builtin", "boringssl": "builtin", "fast": "fast",
             "fast-portable": "fast-portable"}
NUM = r"([0-9]+(?:\.[0-9]+)?)"
OP_RE = re.compile(rf"^op (\S+) batch (\d+) median_us {NUM} min_us {NUM}$")
KV_RE = re.compile(r"^(impl|version|ec_method|rounds) (.+)$")
MAX_ROUNDS = 100001


class BenchParseError(Exception):
    pass


def parse_bench_output(text):
    """Parse one bench run into {impl, version, ec_method, rounds, ops: {op: {batch, median_us, min_us}}}.
    Raises BenchParseError on an unknown or duplicate line, a missing field or a non-positive timing."""
    out, ops = {}, {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if m := OP_RE.match(line):
            if m[1] not in OPS or m[1] in ops:
                raise BenchParseError(f"unknown or duplicate op line: {line!r}")
            med, lo = float(m[3]), float(m[4])
            if not (math.isfinite(med) and med > 0 and 0 < lo <= med):
                raise BenchParseError(f"bad timing in line: {line!r}")
            ops[m[1]] = {"batch": int(m[2]), "median_us": med, "min_us": lo}
        elif m := KV_RE.match(line):
            if m[1] in out:
                raise BenchParseError(f"duplicate line: {line!r}")
            out[m[1]] = m[2].strip()
        else:
            raise BenchParseError(f"unparseable bench line: {line!r}")
    req_ops = REQUIRED_OPS.get(out.get("impl"), OPS)
    missing = [k for k in ("impl", "version", "ec_method", "rounds") if k not in out] + \
              [o for o in req_ops if o not in ops]
    if missing:
        raise BenchParseError(f"bench output lacks {missing}")
    out["rounds"] = int(out["rounds"])
    out["ops"] = ops
    return out


def check_identity(parsed, impl):
    if parsed["impl"] != impl:
        raise BenchParseError(f"binary for {impl} reports impl {parsed['impl']}")
    if parsed["ec_method"] != EC_METHOD[impl]:
        raise BenchParseError(f"{impl} runs EC method {parsed['ec_method']}, expected {EC_METHOD[impl]}")


def records_for(run, order, parsed, host, plat, loads):
    schnorr = parsed["ops"]["schnorr_bip340"]["median_us"]
    return [{
        "schema": 1, "host_id": host, "run": run, "impl": parsed["impl"], "order": order,
        "rounds": parsed["rounds"], "op": op, "batch": v["batch"], "median_us": v["median_us"],
        "min_us": v["min_us"], "schnorr_us": schnorr, "fair_cost": 50 * v["median_us"] / schnorr,
        "version": parsed["version"], "ec_method": parsed["ec_method"],
        "load1_before": loads[0], "load1_after": loads[1], "platform": plat,
    } for op, v in parsed["ops"].items()]


def impl_order(run, impls):
    """Rotate the start by one per run so each implementation takes each position."""
    k = (run - 1) % len(impls)
    return list(impls[k:]) + list(impls[:k])


def platform_info(data, build_dir, impls):
    return {
        "os": f"{platform.system()} {platform.release()}",
        "os_version": os_version(),
        "arch": platform.machine(),
        "cpu": cpu_name(),
        "cc": data["compiler"],
        "sources": {name: src["commit"] for name, src in sorted(data["sources"].items())},
        # secp256k1 is a subtree of Bitcoin Core, so its commit is Core's.
        "secp_commit": data["sources"]["bitcoin"]["commit"],
        "manifest_sha256": build_manifest.sha256_file(os.path.join(build_dir, build_manifest.MANIFEST_NAME)),
        "bench_sha256": {i: data["artifacts"][f"bench-{i}"]["sha256"] for i in impls},
    }


def run_bench(binary, rounds):
    proc = subprocess.run([binary, str(rounds)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{binary} exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc.stdout


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=_int_in(1, 10000, "--runs"), default=5)
    ap.add_argument("--rounds", type=_int_in(1, MAX_ROUNDS, "--rounds"), default=1001)
    ap.add_argument("--impls", default=",".join(IMPLS), help="comma-separated subset of " + ",".join(IMPLS))
    ap.add_argument("--out", type=_out_path, help="output JSONL (default results/<host_id>/p521.jsonl)")
    ap.add_argument("--host-id", type=_host_id_arg, help="override the detected host_id (VM guests)")
    ap.add_argument("--sha-units", type=float, help="measured fair cost of one SHA256 compression here")
    ap.add_argument("--sha-units-source", default="", help="where --sha-units comes from")
    args = ap.parse_args(argv[1:])
    args.impls = [i for i in args.impls.split(",") if i]
    unknown = [i for i in args.impls if i not in IMPLS]
    if unknown or not args.impls:
        ap.error(f"unknown --impls {unknown}")
    return args


def main(argv):
    args = parse_args(argv)
    build_dir = os.environ.get("P521_DIR", os.path.join(ROOT, "build", "p521"))
    try:
        data = build_manifest.read_raw(os.path.join(build_dir, build_manifest.MANIFEST_NAME))
        binaries = build_manifest.verify_binaries(data, build_dir, args.impls)
    except build_manifest.ManifestError as e:
        raise SystemExit(f"{e} (build with scripts/build_p521.sh)")
    plat = platform_info(data, build_dir, args.impls)
    host = args.host_id or host_id()
    out = args.out or os.path.join(ROOT, "results", host, "p521.jsonl")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    records = []
    for run in range(1, args.runs + 1):
        for order, impl in enumerate(impl_order(run, args.impls)):
            before = os.getloadavg()[0]
            text = run_bench(binaries[impl], args.rounds)
            after = os.getloadavg()[0]
            try:
                parsed = parse_bench_output(text)
                check_identity(parsed, impl)
            except BenchParseError as e:
                raise SystemExit(f"{binaries[impl]}: {e}\n--- raw stdout ---\n{text}")
            records += records_for(run, order, parsed, host, plat, (round(before, 2), round(after, 2)))
            print(f"run {run} {impl}: " + ", ".join(
                f"{op}={50 * v['median_us'] / parsed['ops']['schnorr_bip340']['median_us']:.0f}"
                for op, v in parsed["ops"].items() if op != "schnorr_bip340") + f" (load {before:.2f})", flush=True)
    with open(out, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in records)
    md = p521_report.md_path(out)
    with open(md, "w", encoding="utf-8") as f:
        f.write(p521_report.render(records, args.sha_units, args.sha_units_source))
    print(f"wrote {out} and {md}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
