#!/usr/bin/env python3
"""Run the upstream pq_verify_bench interleaved across variants and write JSONL.

The bench binary is the prototype's own, unchanged. This script only parses what it prints.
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
from summarize import ASSIGNED_WEIGHTS  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VARIANTS = ("strict", "native")
# The upstream bench computes iterations as scale * 10000 in a signed 32-bit int.
MAX_SCALE = 107374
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


def _positive(value, what, line):
    if not (math.isfinite(value) and value > 0):
        raise BenchParseError(f"{what} must be a finite positive number in line: {line}")
    return value


def parse_bench_output(text):
    """Parse bench stdout into (schnorr_us, schnorr_ok, liboqs_version, scheme rows).

    Raises BenchParseError on an unknown line, a duplicate or missing schnorr, liboqs or scheme
    line, or a non-positive timing.
    """
    schnorr = version = None
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if m := SCHNORR_RE.match(line):
            if schnorr is not None:
                raise BenchParseError(f"duplicate schnorr line: {line!r}")
            schnorr = (_positive(float(m[1]), "schnorr_us", line), m[2] == "1")
        elif m := VERSION_RE.match(line):
            if version is not None:
                raise BenchParseError(f"duplicate liboqs version line: {line!r}")
            version = m[1]
        elif m := SCHEME_RE.match(line):
            if m[1] not in LIBOQS_NAMES:
                raise BenchParseError(f"unknown scheme {m[1]!r} in line: {line}")
            name = LIBOQS_NAMES[m[1]]
            if any(r["scheme"] == name for r in rows):
                raise BenchParseError(f"duplicate scheme line for {name}: {line!r}")
            rows.append({"scheme": name, "verify_us": _positive(float(m[2]), "verify_us", line),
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


def platform_info(data, build_dir):
    """Platform block for every record: host from this machine, build identity from the manifest."""
    sources = data["sources"]
    return {
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "cpu": cpu_name(),
        "cc": data["compiler"],
        "liboqs_version": data["liboqs_version"],
        "liboqs_commit": sources["liboqs"]["commit"],
        # secp256k1 is a subtree of Bitcoin Core, so its commit is Core's.
        "secp_commit": sources["bitcoin"]["commit"],
        "prototype_commit": sources["bitcoin-pq-softfork"]["commit"],
        "manifest_sha256": build_manifest.sha256_file(os.path.join(build_dir, build_manifest.MANIFEST_NAME)),
        "bench_sha256": {v: data["artifacts"][f"bench-{v}"]["sha256"] for v in VARIANTS},
    }


def run_bench(binary, scale, expected_version):
    proc = subprocess.run([binary, str(scale)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{binary} exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    try:
        parsed = parse_bench_output(proc.stdout)
    except BenchParseError as e:
        raise SystemExit(f"{binary}: {e}\n--- raw stdout ---\n{proc.stdout}")
    if parsed[2] != expected_version:
        raise SystemExit(f"{binary} reports liboqs {parsed[2]}, manifest says {expected_version}")
    return parsed


def variant_order(run):
    """Odd runs strict then native, even runs native then strict, so position bias cancels."""
    return VARIANTS if run % 2 == 1 else VARIANTS[::-1]


def records_for(run, variant, order, parsed, host, plat, scale=None):
    schnorr_us, schnorr_ok, _, rows = parsed
    return [{
        "schema": 1, "host_id": host, "run": run, "variant": variant, "order": order, "scale": scale,
        "scheme": r["scheme"], "verify_us": r["verify_us"], "schnorr_us": schnorr_us,
        "fair_weight": r["fair_weight"], "assigned_weight": ASSIGNED_WEIGHTS[r["scheme"]],
        "ok": r["ok"] and schnorr_ok, "platform": plat,
    } for r in rows]


def _out_path(text):
    """Argparse type: the output's parent must exist or be creatable (a bare filename is fine)."""
    parent = os.path.dirname(os.path.abspath(text))
    existing = parent
    while not os.path.exists(existing):
        existing = os.path.dirname(existing)
    if not os.path.isdir(existing) or not os.access(existing, os.W_OK | os.X_OK):
        raise argparse.ArgumentTypeError(f"cannot create or write to {parent}")
    if os.path.isdir(text):
        raise argparse.ArgumentTypeError(f"{text} is a directory")
    return text


def _int_in(low, high, what):
    def parse(text):
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{what} must be an integer, got {text!r}")
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{what} must be in {low}..{high}, got {value}")
        return value
    return parse


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", type=_int_in(1, sys.maxsize, "--runs"), default=5)
    ap.add_argument("--scale", type=_int_in(1, MAX_SCALE, "--scale"), default=2,
                    help=f"bench iteration scale (argument 1), 1..{MAX_SCALE}")
    ap.add_argument("--out", type=_out_path, help="output JSONL (default results/<host_id>/verify.jsonl)")
    return ap.parse_args(argv[1:])


def main(argv):
    args = parse_args(argv)
    build_dir = os.environ.get("BUILD_DIR", os.path.join(ROOT, "build"))
    try:
        data = build_manifest.load(os.path.join(build_dir, build_manifest.MANIFEST_NAME))
        binaries = build_manifest.verify_binaries(data, build_dir, VARIANTS)
    except build_manifest.ManifestError as e:
        raise SystemExit(str(e))
    plat = platform_info(data, build_dir)

    host = host_id()
    out = args.out or os.path.join(ROOT, "results", host, "verify.jsonl")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    records = []
    for run in range(1, args.runs + 1):
        for order, variant in enumerate(variant_order(run)):
            parsed = run_bench(binaries[variant], args.scale, data["liboqs_version"])
            records += records_for(run, variant, order, parsed, host, plat, args.scale)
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
