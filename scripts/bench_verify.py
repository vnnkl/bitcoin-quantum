#!/usr/bin/env python3
"""Run the upstream pq_verify_bench interleaved across variants and write JSONL.

The bench binary is the prototype's own, unchanged. This script only parses what it prints.
"""
import argparse
import json
import os
import platform
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from summarize import ASSIGNED_WEIGHTS  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VARIANTS = ("strict", "native")
LIBOQS_NAMES = {
    "ML-DSA-44": "ML-DSA-44",
    "SLH_DSA_PURE_SHA2_128S": "SLH-DSA-SHA2-128s",
    "Falcon-padded-512": "Falcon-512",
}
NUM = r"([0-9]+(?:\.[0-9]+)?)"
SCHNORR_RE = re.compile(rf"^schnorr_us {NUM} \(ok=([01])\)$")
VERSION_RE = re.compile(r"^liboqs (\S+)$")
SCHEME_RE = re.compile(
    rf"^(\S+) verify_us {NUM} ratio_vs_schnorr {NUM} fair_weight (\d+) \(ok=([01])\)$"
)


class BenchParseError(Exception):
    pass


def parse_bench_output(text):
    """Parse bench stdout into (schnorr_us, schnorr_ok, liboqs_version, scheme rows).

    Raises BenchParseError on any line that is not understood or any unknown scheme.
    """
    schnorr = version = None
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if m := SCHNORR_RE.match(line):
            schnorr = (float(m[1]), m[2] == "1")
        elif m := VERSION_RE.match(line):
            version = m[1]
        elif m := SCHEME_RE.match(line):
            if m[1] not in LIBOQS_NAMES:
                raise BenchParseError(f"unknown scheme {m[1]!r} in line: {line}")
            rows.append({"scheme": LIBOQS_NAMES[m[1]], "verify_us": float(m[2]),
                         "fair_weight": int(m[4]), "ok": m[5] == "1"})
        else:
            raise BenchParseError(f"unparseable bench line: {line!r}")
    if schnorr is None or version is None:
        raise BenchParseError("bench output lacks schnorr_us or liboqs version line")
    missing = set(ASSIGNED_WEIGHTS) - {r["scheme"] for r in rows}
    if missing:
        raise BenchParseError(f"bench output lacks schemes: {sorted(missing)}")
    return schnorr[0], schnorr[1], version, rows


def _slug(text):
    text = re.sub(r"\((?:R|TM)\)|\bCPU\b|@.*$|\d+(?:\.\d+)?\s*GHz", "", text, flags=re.I)
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def cpu_name():
    system = platform.system()
    try:
        if system == "Darwin":
            return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        if system == "Linux":
            with open("/proc/cpuinfo", encoding="utf-8") as f:
                for line in f:
                    if line.startswith(("model name", "Model", "Hardware")):
                        return line.split(":", 1)[1].strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    return platform.processor() or "unknown-cpu"


def host_id():
    return "-".join([platform.machine().lower(), _slug(cpu_name()), platform.system().lower()])


def git_head(path):
    try:
        return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit(f"cannot read git HEAD of {path}; run scripts/build_deps.sh first")


def platform_info(vendor_dir, liboqs_version):
    cc = subprocess.check_output(["c++", "--version"], text=True).splitlines()[0]
    return {
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "cpu": cpu_name(),
        "cc": cc,
        "liboqs_version": liboqs_version,
        "liboqs_commit": git_head(os.path.join(vendor_dir, "liboqs")),
        # secp256k1 is a subtree of Bitcoin Core, so its commit is Core's.
        "secp_commit": git_head(os.path.join(vendor_dir, "bitcoin")),
        "prototype_commit": git_head(os.path.join(vendor_dir, "bitcoin-pq-softfork")),
    }


def run_bench(binary, scale):
    proc = subprocess.run([binary, str(scale)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{binary} exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    try:
        return parse_bench_output(proc.stdout)
    except BenchParseError as e:
        raise SystemExit(f"{binary}: {e}\n--- raw stdout ---\n{proc.stdout}")


def records_for(run, variant, parsed, host, plat):
    schnorr_us, schnorr_ok, _, rows = parsed
    return [{
        "schema": 1, "host_id": host, "run": run, "variant": variant,
        "scheme": r["scheme"], "verify_us": r["verify_us"], "schnorr_us": schnorr_us,
        "fair_weight": r["fair_weight"], "assigned_weight": ASSIGNED_WEIGHTS[r["scheme"]],
        "ok": r["ok"] and schnorr_ok, "platform": plat,
    } for r in rows]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--scale", type=int, default=2, help="bench iteration scale (argument 1)")
    ap.add_argument("--out", help="output JSONL (default results/<host_id>/verify.jsonl)")
    args = ap.parse_args(argv[1:])

    build_dir = os.environ.get("BUILD_DIR", os.path.join(ROOT, "build"))
    vendor_dir = os.environ.get("VENDOR_DIR", os.path.join(ROOT, "vendor"))
    binaries = {v: os.path.join(build_dir, "bin", f"pq_verify_bench_{v}") for v in VARIANTS}
    for path in binaries.values():
        if not os.access(path, os.X_OK):
            raise SystemExit(f"missing {path}; run scripts/build_deps.sh first")

    host = host_id()
    out = args.out or os.path.join(ROOT, "results", host, "verify.jsonl")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    records, plat = [], None
    for run in range(1, args.runs + 1):
        for variant in VARIANTS:
            parsed = run_bench(binaries[variant], args.scale)
            plat = plat or platform_info(vendor_dir, parsed[2])
            records += records_for(run, variant, parsed, host, plat)
            print(f"run {run} {variant}: " + ", ".join(
                f"{r['scheme']}={r['fair_weight']}" for r in parsed[3]), flush=True)
    with open(out, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in records)
    print(f"wrote {out}")
    failed = [r for r in records if not r["ok"]]
    if failed:
        print(f"ERROR: {len(failed)} record(s) with ok=0", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
