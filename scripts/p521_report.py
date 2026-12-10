#!/usr/bin/env python3
"""Markdown summary of results/<host_id>/p521.jsonl: fair cost per implementation and operation,
and the CHECKSIGMUX budget analysis at the measured costs.

Usage: p521_report.py <p521.jsonl> [--sha-units U --sha-units-source TEXT] [--out PATH]
--sha-units is the measured fair cost of one SHA256 compression on this platform; without it the
SHRINCS costs use only SHRINCS.md's own 50/127 conversion.
"""
import argparse
import json
import math
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p521_budget as budget  # noqa: E402

SCHNORR = "schnorr_bip340"
PARSE = "p521_parse_compressed"
OPS = ("p521_ecdsa_verify", "p521_schnorr_core", PARSE)
VERIFY_OPS = ("p521_ecdsa_verify", "p521_schnorr_core")
IMPL_ORDER = ("openssl", "openssl-nistp", "awslc", "boringssl", "fast", "fast-portable")
REQUIRED = {"schema": int, "host_id": str, "run": int, "impl": str, "op": str, "median_us": float,
            "schnorr_us": float, "fair_cost": float, "platform": dict}


class ReportError(Exception):
    pass


def validate(records):
    if not records:
        raise ReportError("no records")
    seen = set()
    for r in records:
        for key, typ in REQUIRED.items():
            v = r.get(key)
            if isinstance(v, bool) or not isinstance(v, (int, float) if typ is float else typ):
                raise ReportError(f"record field {key!r} missing or not {typ.__name__}: {r}")
        if r["schema"] != 1:
            raise ReportError("unsupported schema")
        for key in ("median_us", "schnorr_us", "fair_cost"):
            if not (math.isfinite(r[key]) and r[key] > 0):
                raise ReportError(f"{key} must be finite and positive: {r}")
        if abs(r["fair_cost"] - 50 * r["median_us"] / r["schnorr_us"]) > 1e-6 * r["fair_cost"]:
            raise ReportError(f"fair_cost disagrees with the timings: {r}")
        k = (r["run"], r["impl"], r["op"])
        if k in seen:
            raise ReportError(f"duplicate row {k}")
        seen.add(k)
    if len({r["host_id"] for r in records}) != 1:
        raise ReportError("records from more than one host_id")


def per_run(records):
    """{impl: {run: {op: median_us, ...}}}"""
    out = {}
    for r in records:
        out.setdefault(r["impl"], {}).setdefault(r["run"], {})[r["op"]] = r["median_us"]
    return out


def fair_series(runs, ops):
    """Per-run fair cost of running `ops` back to back (summed time), vs that run's Schnorr."""
    return [50 * sum(t[o] for o in ops) / t[SCHNORR] for t in runs.values() if all(o in t for o in ops)]


def stats(values):
    return statistics.median(values), min(values), max(values)


def impls_in(table):
    return [i for i in IMPL_ORDER if i in table] + sorted(i for i in table if i not in IMPL_ORDER)


def cost_rows(table):
    """[(impl, label, us_median, (fair median, min, max), runs)] for each op and each verify+parse."""
    rows = []
    for impl in impls_in(table):
        runs = table[impl]
        combos = [((op,), op) for op in OPS] + [((op, PARSE), f"{op} + parse") for op in VERIFY_OPS]
        for ops, label in combos:
            series = fair_series(runs, ops)
            if series:
                us = statistics.median(sum(t[o] for o in ops) for t in runs.values() if all(o in t for o in ops))
                rows.append((impl, label, us, stats(series), len(series)))
    return rows


def best(rows, label):
    """Lowest median fair cost for this label across implementations: (impl, fair median)."""
    cands = [(r[3][0], r[0]) for r in rows if r[1] == label]
    fair, impl = min(cands)
    return impl, fair


def spends(units):
    out = [budget.single_spend(d) for d in (0, 1)]
    for shrincs in (budget.SHRINCS_STATEFUL_548, budget.SHRINCS_STATEFUL_MIN, budget.SHRINCS_STATELESS):
        out += [budget.hybrid_spend(shrincs, d, units) for d in (0, 1)]
    return out


def _fit(spend, cost):
    c = math.ceil(cost)
    return "yes" if spend.fits(c) else f"no (+{budget.padding_to_fit(spend, c)} B)"


def budget_section(rows, sha_units, sha_source):
    has_ecdsa = any(r[1] == "p521_ecdsa_verify + parse" for r in rows)
    ecdsa_impl, ecdsa = best(rows, "p521_ecdsa_verify + parse") if has_ecdsa else (None, None)
    core_impl, core = best(rows, "p521_schnorr_core + parse")
    bases = [("SHRINCS.md, 50/127", budget.shrincs_units_per_compression())]
    if sha_units:
        bases.append((f"measured, {sha_units}", sha_units))
    ecdsa_note = f"ECDSA verify + parse {ecdsa:.0f} ({ecdsa_impl}); " if has_ecdsa else ""
    lines = ["## Budget at the measured cost", "",
             f"Fair P-521 cost used: cheapest median over implementations. {ecdsa_note}"
             f"Schnorr core + parse {core:.0f} ({core_impl}).",
             "Byte sizes: `scripts/p521_budget.py` `Sizes` (132 B signature + hash_type, flag + 67 B key,",
             "P2MR control block 1 + 32 x depth). SHRINCS at its worst-case compression count.", ""]
    for name, units in bases:
        lines += [f"SHRINCS cost basis: {name} units per compression"
                  + (f" ({sha_source})" if sha_source and units == sha_units else "") + ".", "",
                  "| spend | witness B | budget | SHRINCS cost | max P-521 cost c | fits at ECDSA+parse | "
                  "fits at Schnorr core+parse |", "|---|---|---|---|---|---|---|"]
        for s in spends(units):
            ecdsa_cell = _fit(s, ecdsa) if has_ecdsa else "-"
            lines.append(f"| {s.name} | {s.witness_bytes} | {s.budget} | {s.other_cost or '-'} | {s.max_p521_cost} "
                         f"| {ecdsa_cell} | {_fit(s, core)} |")
        lines.append("")
    lines += ["Worst-case block validation time vs Taproot when P-521 is charged the c that lets a",
              "single-key ECC leaf fit (multiplier = fair / c):", "",
              "| depth | c | ECDSA+parse | Schnorr core+parse |", "|---|---|---|---|"]
    for d in (0, 1):
        c = budget.single_spend(d).max_p521_cost
        ecdsa_mult = f"{budget.worst_case_multiplier(ecdsa, c):.2f}x" if has_ecdsa else "-"
        lines.append(f"| {d} | {c} | {ecdsa_mult} "
                     f"| {budget.worst_case_multiplier(core, c):.2f}x |")
    return lines


def render(records, sha_units=None, sha_source=""):
    validate(records)
    table = per_run(records)
    rows = cost_rows(table)
    first = records[0]
    plat = first["platform"]
    loads = [r[k] for r in records for k in ("load1_before", "load1_after") if isinstance(r.get(k), (int, float))]
    runs = len({r["run"] for r in records})
    lines = [f"# P-521 verify cost vs BIP-340 Schnorr: {first['host_id']}", "",
             "Generated by `scripts/p521_report.py` from `p521.jsonl`. Fair cost = 50 x t / t_schnorr, where",
             "t_schnorr is libsecp256k1 xonly parse + `secp256k1_schnorrsig_verify` timed in the same process.", "",
             f"- runs: {runs}, rounds per run: {first.get('rounds')}",
             f"- os: {plat.get('os')} ({plat.get('os_version')}), arch {plat.get('arch')}, cpu {plat.get('cpu')}",
             f"- compiler: {plat.get('cc')}",
             f"- sources: " + ", ".join(f"{k} `{v[:12]}`" for k, v in sorted(plat.get('sources', {}).items())),
             f"- 1-min load average around each binary: {min(loads):.2f}..{max(loads):.2f}" if loads else "- load: not recorded",
             ""]
    lines += ["## Cost per implementation", "",
              "Medians over runs of each run's median. Fair cost median [min..max] over runs.", "",
              "| impl | operation | median us | fair cost | runs |", "|---|---|---|---|---|"]
    for impl in impls_in(table):
        sch = statistics.median(t[SCHNORR] for t in table[impl].values())
        lines.append(f"| {impl} | {SCHNORR} | {sch:.2f} | 50 | {len(table[impl])} |")
        for r in (x for x in rows if x[0] == impl):
            med, lo, hi = r[3]
            lines.append(f"| {impl} | {r[1]} | {r[2]:.2f} | {med:.1f} [{lo:.1f}..{hi:.1f}] | {r[4]} |")
    versions = sorted({(r["impl"], r.get("version", ""), r.get("ec_method", "")) for r in records})
    lines += ["", "Library versions as reported by the binaries:", ""]
    lines += [f"- {i}: {v} (EC method: {m})" for i, v, m in versions]
    lines += [""] + budget_section(rows, sha_units, sha_source)
    return "\n".join(lines) + "\n"


def md_path(jsonl):
    """The summary sits next to its data: p521.jsonl -> p521.md, p521_rerun.jsonl -> p521_rerun.md."""
    return os.path.splitext(os.path.abspath(jsonl))[0] + ".md"


def load_jsonl(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError) as e:
        raise ReportError(f"cannot read {path}: {e}")


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("jsonl")
    ap.add_argument("--sha-units", type=float)
    ap.add_argument("--sha-units-source", default="")
    ap.add_argument("--out")
    args = ap.parse_args(argv[1:])
    try:
        text = render(load_jsonl(args.jsonl), args.sha_units, args.sha_units_source)
    except ReportError as e:
        print(f"invalid dataset: {e}", file=sys.stderr)
        return 3
    out = args.out or md_path(args.jsonl)
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
