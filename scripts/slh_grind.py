#!/usr/bin/env python3
"""Drive build/slh/slhx and build/slh/slh_time (see tools/slh/) and keep raw data.

  corpus  N random SLH-DSA-SHA2-128s signatures (fresh key per signature), signed in
          parallel, then their exact verify cost (compressions, per-layer chain steps).
  roots   greedy choice of the top L hypertree layers for one key: for each layer, the
          chain-step cost of all 512 subtrees, pick the most expensive.
  grind   roots, then parallel R search for that prefix; each hit is signed and counted.
  select  pick the most expensive signature of each grind_<prefix>L* run plus a typical
          one (count nearest the model mean) and re-create them as build/slh/<prefix>sel.bin.
  time    serial timing of a record file with load average before and after.
  core    serial runs of the Core test case p2mr_pq_slh_grind_bench on chosen signatures.

Output goes to results/<host_id>/slh/. Records (pk||msg||sig) go to build/slh/ because
every one can be re-created from the seeds in the CSVs.
"""
import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_verify import host_id  # noqa: E402
from slh_report import TOTAL, moments  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("SLH_BIN_DIR", ROOT / "build" / "slh"))
SLHX = BIN / "slhx"
SLH_TIME = BIN / "slh_time"
LAYERS = 7
HP = 9
# Message of the prototype's tools/pq_verify_bench.cpp: msg[i] = i * 7 + 1.
BENCH_MSG = bytes((i * 7 + 1) & 0xFF for i in range(32)).hex()


def results_dir():
    d = ROOT / "results" / host_id() / "slh"
    d.mkdir(parents=True, exist_ok=True)
    return d


def run(args):
    """Run a tool, return stdout; any failure is fatal with the tool's stderr."""
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"{' '.join(map(str, args))} failed ({p.returncode}): {p.stderr.strip()}")
    return p.stdout


def rows(text):
    return list(csv.DictReader(io.StringIO(text)))


def write_csv(path, records):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        w.writeheader()
        w.writerows(records)


def repo_path(path):
    """Path as recorded in results: repo-relative, or just the file name if outside the repo."""
    path = Path(path)
    if not path.is_absolute():
        return str(path)
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return path.name


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_avg():
    return [round(x, 2) for x in os.getloadavg()]


def parallel(cmds, jobs):
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        return list(ex.map(run, cmds))


def cmd_corpus(a):
    out = results_dir()
    slices = [(a.n * j // a.jobs, a.n * (j + 1) // a.jobs) for j in range(a.jobs)]
    parts = [BIN / f"corpus.part{j}.bin" for j in range(a.jobs)]
    t0 = time.time()
    gen = parallel([[SLHX, "gen", lo, hi - lo, p] for (lo, hi), p in zip(slices, parts)], a.jobs)
    wall = time.time() - t0
    corpus = BIN / "corpus.bin"
    with open(corpus, "wb") as f:
        for p in parts:
            f.write(p.read_bytes())
            p.unlink()
    write_csv(out / "corpus_gen.csv", [r for g in gen for r in rows(g)])
    counts = rows(run([SLHX, "count", corpus]))
    write_csv(out / "corpus_counts.csv", counts)
    bad = [r["id"] for r in counts if r["ok"] != "1"]
    meta = {"n": a.n, "jobs": a.jobs, "wall_s": round(wall, 1), "records": repo_path(corpus),
            "records_sha256": sha256_file(corpus), "slhx_sha256": sha256_file(SLHX), "not_ok": bad}
    (out / "corpus_meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(json.dumps(meta, indent=1))


def greedy_roots(key, layers, out):
    """Top-down: for layer 6, 5, ..., pick the subtree whose root costs most to verify.
    Returns the chosen idx_tree prefix and one summary row per layer."""
    prefix, chosen = 0, []
    for j in range(LAYERS - 1, LAYERS - 1 - layers, -1):
        path = out / f"roots_key{key}_layer{j}_parent{prefix}.csv"
        if not path.exists():
            path.write_text(run([SLHX, "roots", key, j, prefix]))
        rs = rows(path.read_text())
        best = max(rs, key=lambda r: (int(r["chain_steps"]), -int(r["t"])))
        chosen.append({"layer": j, "parent": prefix, "t": int(best["t"]),
                       "chain_steps": int(best["chain_steps"]),
                       "compressions": sum(int(r["compressions"]) for r in rs),
                       "seconds": round(sum(float(r["seconds"]) for r in rs), 2), "file": path.name})
        prefix = (prefix << HP) | int(best["t"])
    return prefix, chosen


def cmd_roots(a):
    prefix, chosen = greedy_roots(a.key, a.layers, results_dir())
    print(json.dumps({"key": a.key, "prefix": prefix, "layers": chosen}, indent=1))


def cmd_grind(a):
    out = results_dir()
    prefix, chosen = greedy_roots(a.key, a.layers, out)
    bits = HP * a.layers
    shares = [a.hits * (j + 1) // a.jobs - a.hits * j // a.jobs for j in range(a.jobs)]
    base = 1000 * a.layers
    t0 = time.time()
    outs = parallel([[SLHX, "grind", a.key, a.msg, bits, prefix, base + j, 0, h]
                     for j, h in enumerate(shares) if h > 0], a.jobs)
    wall = time.time() - t0
    hits = []
    for j, o in enumerate(outs):
        for r in rows(o):
            r["worker"] = base + j
            hits.append(r)
    tag = a.tag or f"L{a.layers}"
    write_csv(out / f"grind_{tag}.csv", hits)
    best = max(hits, key=lambda r: int(r["compressions"]))
    meta = {"key": a.key, "msg": a.msg, "layers": a.layers, "bits": bits, "prefix": prefix,
            "roots": chosen, "hits": len(hits), "jobs": a.jobs, "wall_s": round(wall, 1),
            "not_ok": sum(r["ok"] != "1" for r in hits), "best_R": best["R"],
            "best_compressions": int(best["compressions"]), "slhx_sha256": sha256_file(SLHX),
            "load_after": load_avg()}
    (out / f"grind_{tag}.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(json.dumps(meta, indent=1))


def cmd_select(a):
    out = results_dir()
    picked = []
    for meta_path in sorted(out.glob(f"grind_{a.prefix}L*.json")):
        meta = json.loads(meta_path.read_text())
        hits = rows(meta_path.with_suffix(".csv").read_text())
        if meta["layers"] == 0:
            mean = moments(TOTAL)[0]
            typical = min(hits, key=lambda r: abs(int(r["compressions"]) - mean))
            picked.append(("random", meta, typical))
        picked.append((f"ground_L{meta['layers']}", meta, max(hits, key=lambda r: int(r["compressions"]))))
    records = BIN / f"{a.prefix}sel.bin"
    records.unlink(missing_ok=True)
    labels = []
    for label, meta, r in picked:
        res = rows(run([SLHX, "eval", meta["key"], meta["msg"], r["R"], records]))[0]
        assert res["compressions"] == r["compressions"] and res["ok"] == "1", (label, res)
        labels.append({"label": label, "key": meta["key"], "msg": meta["msg"], "R": r["R"],
                       "compressions": r["compressions"]})
    write_csv(out / f"{a.prefix}labels.csv", labels)
    print(f"{records}: " + ", ".join(f"{l['label']}={l['compressions']}" for l in labels))


def cmd_core(a):
    out = results_dir()
    spec = rows(Path(a.spec).read_text())
    sigs = BIN / "core_sigs.txt"
    with open(sigs, "w") as f:
        for s in spec:
            rec = BIN / "core_sig.bin"
            rec.unlink(missing_ok=True)
            res = rows(run([SLHX, "eval", s["key"], s["msg"], s["R"], rec]))[0]
            assert res["ok"] == "1", s
            f.write(f"{s['case']} {s['label']} {rec.read_bytes()[64:].hex()}\n")
    keys = {s["key"] for s in spec}
    assert len(keys) == 1, "one SLH-DSA key per leaf"
    env = dict(os.environ, PQ_SLH_PK=run([SLHX, "pk", keys.pop()]).strip(), PQ_SLH_SIGS=str(sigs),
               PQ_SLH_ROUNDS=str(a.rounds), PQ_SLH_REPS=str(a.reps))
    cmd = [str(a.test_bitcoin), "-t", "p2mr_pq_tests/p2mr_pq_slh_grind_bench", "--log_level=message", "--color_output=no"]
    for i in range(1, a.runs + 1):
        before = load_avg()
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        after = load_avg()
        if p.returncode != 0:
            sys.exit(f"core run {i} failed: {p.stdout[-2000:]} {p.stderr[-2000:]}")
        text = (f"# load_before {before}\n# load_after {after}\n# test_bitcoin_sha256 {sha256_file(a.test_bitcoin)}\n"
                f"# rounds {a.rounds} reps {a.reps}\n" + p.stdout + p.stderr)
        (out / f"core_bench_run{i}.txt").write_text(text)
        print(f"run {i}: load {before} -> {after}")


def cmd_time(a):
    before = load_avg()
    t0 = time.time()
    text = run([SLH_TIME, a.records, a.k])
    meta = {"records": repo_path(a.records), "records_sha256": sha256_file(a.records), "k": a.k,
            "slh_time_sha256": sha256_file(SLH_TIME), "load_before": before,
            "load_after": load_avg(), "wall_s": round(time.time() - t0, 1),
            "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0))}
    out = results_dir() / a.out
    out.write_text(text)
    out.with_suffix(".json").write_text(json.dumps(meta, indent=1) + "\n")
    print(json.dumps(meta, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("corpus")
    p.add_argument("--n", type=int, default=2000)
    p.add_argument("--jobs", type=int, default=12)
    p.set_defaults(f=cmd_corpus)
    p = sub.add_parser("roots")
    p.add_argument("--key", type=int, required=True)
    p.add_argument("--layers", type=int, choices=range(1, LAYERS), required=True)
    p.set_defaults(f=cmd_roots)
    p = sub.add_parser("grind")
    p.add_argument("--key", type=int, required=True)
    p.add_argument("--msg", default=BENCH_MSG)
    p.add_argument("--layers", type=int, choices=range(0, LAYERS), required=True)
    p.add_argument("--hits", type=int, required=True)
    p.add_argument("--jobs", type=int, default=12)
    p.add_argument("--tag")
    p.set_defaults(f=cmd_grind)
    p = sub.add_parser("select")
    p.add_argument("--prefix", default="A_", help="grind tag prefix, e.g. A_ for grind_A_L*.csv")
    p.set_defaults(f=cmd_select)
    p = sub.add_parser("core")
    p.add_argument("spec", help="CSV: case,label,key,msg,R (case A or C)")
    p.add_argument("--test-bitcoin", default=ROOT / "build" / "core-pq-slh" / "build-slh" / "bin" / "test_bitcoin")
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--reps", type=int, default=11)
    p.set_defaults(f=cmd_core)
    p = sub.add_parser("time")
    p.add_argument("records")
    p.add_argument("--k", type=int, default=31)
    p.add_argument("--out", required=True, help="CSV file name inside results/<host_id>/slh/")
    p.set_defaults(f=cmd_time)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
