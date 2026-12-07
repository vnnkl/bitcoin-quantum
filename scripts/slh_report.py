#!/usr/bin/env python3
"""Tables for results/<host_id>/slh_grinding.md, recomputed from the raw CSVs in
results/<host_id>/slh/. Prints Markdown to stdout.

Model (exact, no sampling): SLH-DSA-SHA2-128s verify spends 324 fixed SHA-256
compressions plus, for each of the 7 hypertree layers, sum(15 - digit) over the 35
base-16 digits of the WOTS+ message and its checksum. With csum = sum(15 - d) over the
32 message digits, a layer costs csum + 45 - hexdigitsum(csum). Messages are hash
outputs, so the 32 digits are modelled as independent uniform values.
"""
import csv
import json
import math
import re
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_verify import host_id  # noqa: E402

FIXED = 324
LAYERS = 7
HP = 9
WEIGHT = 1100
SCHNORR_WEIGHT = 50
THEORETICAL_MAX = FIXED + LAYERS * 510
CHECKPOINTS = [100, 1000, 10000]


# ---------- exact model ----------

def layer_dist():
    """P(chain steps of one layer = w)."""
    d = [1.0]
    for _ in range(32):
        nd = [0.0] * (len(d) + 15)
        for s, p in enumerate(d):
            for x in range(16):
                nd[s + x] += p / 16
        d = nd
    out = {}
    for cs, p in enumerate(d):
        w = cs + 45 - (cs >> 8) - ((cs >> 4) & 15) - (cs & 15)
        out[w] = out.get(w, 0.0) + p
    return out


def convolve(a, b):
    out = {}
    for x, p in a.items():
        for y, q in b.items():
            out[x + y] = out.get(x + y, 0.0) + p * q
    return out


def sum_dist(n):
    d = {0: 1.0}
    for _ in range(n):
        d = convolve(d, LAYER)
    return d


def moments(d):
    m = sum(x * p for x, p in d.items())
    return m, math.sqrt(sum((x - m) ** 2 * p for x, p in d.items()))


def expected_max(d, n):
    e, c, prev = 0.0, 0.0, 0.0
    for x in sorted(d):
        c += d[x]
        e += x * (c ** n - prev ** n)
        prev = c
    return e


def tail(d, threshold):
    return sum(p for x, p in d.items() if x > threshold)


LAYER = layer_dist()
TOTAL = {FIXED + x: p for x, p in sum_dist(LAYERS).items()}


# ---------- data ----------

def read(path):
    with open(path) as f:
        return list(csv.DictReader(f))


def linfit(xs, ys):
    mx, my = st.mean(xs), st.mean(ys)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
    a = my - b * mx
    res = [y - (a + b * x) for x, y in zip(xs, ys)]
    return a, b, res


def fmt(x, nd=1):
    return f"{x:,.{nd}f}"


def corpus_section(d):
    counts = read(d / "corpus_counts.csv")
    timing = read(d / "corpus_time.csv")
    meta = json.loads((d / "corpus_time.json").read_text())
    c = {r["id"]: int(r["compressions"]) for r in counts}
    assert all(r["ok"] == "1" for r in counts + timing), "a corpus signature failed to verify"
    assert {r["fixed"] for r in counts} == {str(FIXED)}, "fixed part is not constant"
    xs = [c[r["id"]] for r in timing]
    m, sd = moments(TOTAL)
    print("## Random signatures\n")
    print(f"{len(counts)} signatures, fresh key each. Timing: k={meta['k']} per signature, "
          f"load {meta['load_before']} before, {meta['load_after']} after.\n")
    print("| | mean | sd | min | max |")
    print("|---|---|---|---|---|")
    print(f"| compressions, measured | {fmt(st.mean(xs))} | {fmt(st.pstdev(xs))} | {min(xs)} | {max(xs)} |")
    print(f"| compressions, exact model | {fmt(m)} | {fmt(sd)} | {FIXED + LAYERS * 45} | {THEORETICAL_MAX} |")
    ws = [int(r[f"w{j}"]) for r in counts for j in range(LAYERS)]
    lm, lsd = moments(LAYER)
    print(f"| one layer's chain steps, measured | {fmt(st.mean(ws))} | {fmt(st.pstdev(ws))} | {min(ws)} | {max(ws)} |")
    print(f"| one layer's chain steps, model | {fmt(lm)} | {fmt(lsd)} | 45 | 510 |\n")

    sch = [float(r["schnorr_min_us"]) for r in timing]
    fast_cut = st.median(sch) * 1.02
    fast = [r for r in timing if float(r["schnorr_min_us"]) <= fast_cut]
    a, b, res = linfit([c[r["id"]] for r in fast], [float(r["slh_min_us"]) for r in fast])
    ratio_a, ratio_b, ratio_res = linfit(xs, [float(r["slh_min_us"]) / float(r["schnorr_min_us"]) for r in timing])
    s_med = st.median(float(r["schnorr_min_us"]) for r in fast)
    print("Verify time against exact compressions (min of k):\n")
    print("| fit | n | intercept | slope | residual sd | max abs residual |")
    print("|---|---|---|---|---|---|")
    print(f"| verify_us, records whose Schnorr min is within 2% of the median | {len(fast)} | {a:.2f} us | "
          f"{b * 1000:.2f} ns/compression | {st.pstdev(res):.2f} us | {max(map(abs, res)):.2f} us |")
    print(f"| verify_us / schnorr_us, all records | {len(timing)} | {ratio_a:.3f} | {ratio_b * 1000:.4f} per 1000 | "
          f"{st.pstdev(ratio_res):.3f} | {max(map(abs, ratio_res)):.3f} |\n")
    fw = lambda comp: SCHNORR_WEIGHT * (ratio_a + ratio_b * comp)
    c1100 = (WEIGHT / SCHNORR_WEIGHT - ratio_a) / ratio_b
    fws = [SCHNORR_WEIGHT * float(r["slh_min_us"]) / float(r["schnorr_min_us"]) for r in timing]
    print(f"Per-record fair weight (50 x slh_min / schnorr_min): median {fmt(st.median(fws))}, "
          f"range {fmt(min(fws))}..{fmt(max(fws))}. Schnorr min median {s_med:.3f} us.\n")
    print(f"From the ratio fit: fair weight {fmt(fw(m))} at the mean count, {fmt(fw(THEORETICAL_MAX))} at the "
          f"theoretical maximum ({THEORETICAL_MAX}); weight {WEIGHT} is reached at {fmt(c1100, 0)} compressions. "
          f"P(random signature above that) = {tail(TOTAL, c1100):.2e} (model).\n")
    return fw


def ordered_hits(hits):
    """Interleave workers round-robin: the order a parallel attacker finds them."""
    by_worker = {}
    for h in hits:
        by_worker.setdefault(h["worker"], []).append(h)
    out, i = [], 0
    lists = list(by_worker.values())
    while any(i < len(l) for l in lists):
        out += [l[i] for l in lists if i < len(l)]
        i += 1
    return out


def grind_section(d, fw):
    print("## Grinding\n")
    print("L = top hypertree layers fixed (greedy, most expensive of 512 subtrees each). "
          "Cost = core-seconds on this machine, counted from each process's own timers "
          "(roots + R search + signing every candidate).\n")
    print("| strategy | candidates | core-s | best compressions | model E[best] | fair weight at best (fit) |")
    print("|---|---|---|---|---|---|")
    for meta_path in sorted(d.glob("grind_A_L*.json")):
        meta = json.loads(meta_path.read_text())
        hits = ordered_hits(read(meta_path.with_suffix(".csv")))
        assert all(h["ok"] == "1" for h in hits), f"{meta_path.name}: a signature failed to verify"
        L = meta["layers"]
        roots_s = sum(r["seconds"] for r in meta["roots"])
        top = sum(r["chain_steps"] for r in meta["roots"])
        rest = sum_dist(LAYERS - L)
        cost, best = roots_s, 0
        for k, h in enumerate(hits, 1):
            cost += float(h["search_s"]) + float(h["sign_s"])
            best = max(best, int(h["compressions"]))
            if k in CHECKPOINTS or k == len(hits):
                model = FIXED + top + expected_max(rest, k)
                print(f"| L={L} | {k:,} | {fmt(cost, 0)} | {best} | {fmt(model)} | {fmt(fw(best))} |")
    print()


def extrapolation_section(d, fw):
    """Expected best per strategy and budget: exact top layers from the roots files of the
    L=3 run's key, the model for everything else, measured per-try and per-sign cost."""
    metas = {json.loads(p.read_text())["layers"]: json.loads(p.read_text()) for p in d.glob("grind_A_L*.json")}
    if 0 not in metas or 3 not in metas:
        return
    l3_hits = read(d / "grind_A_L3.csv")
    per_try = sum(float(h["search_s"]) for h in l3_hits) / sum(int(h["tries"]) for h in l3_hits)
    per_sign = st.median(float(h["sign_s"]) for h in read(d / "grind_A_L0.csv"))
    per_layer_roots = st.mean(r["seconds"] for r in metas[3]["roots"])
    prefix, top = 0, []
    for j in range(LAYERS - 1, 0, -1):
        rows = read(d / f"roots_key{metas[3]['key']}_layer{j}_parent{prefix}.csv")
        best = max(rows, key=lambda r: (int(r["chain_steps"]), -int(r["t"])))
        top.append(int(best["chain_steps"]))
        prefix = (prefix << HP) | int(best["t"])
    print("## Attacker frontier (inferred)\n")
    print(f"Expected best compressions after H signed candidates, greedy L. Measured inputs: "
          f"{per_try * 1e9:.0f} ns per R try (L=3 run, portable C SHA-256, under load), "
          f"{per_sign:.3f} s per signature (median, L=0 run), {per_layer_roots:.1f} s of roots per layer. "
          f"Top-layer chain steps of this key, exact: {top}. Lower layers: model. "
          "Cost = L x roots + H x (2^(9L) tries + one signature), in core-hours.\n")
    print("| L | H | core-hours | E[best compressions] | fair weight (fit) |")
    print("|---|---|---|---|---|")
    for L in range(LAYERS):
        rest = sum_dist(LAYERS - L)
        for h in (1, 10**3, 10**4, 10**5, 10**6):
            hours = (L * per_layer_roots + h * (2 ** (HP * L) * per_try + per_sign)) / 3600
            if L >= 4 and h > 1:
                continue
            comp = FIXED + sum(top[:L]) + expected_max(rest, h)
            print(f"| {L} | {h:,} | {hours:.3g} | {fmt(comp)} | {fmt(fw(comp))} |")
    print()


def ground_timing_section(d, fw):
    runs = sorted(d.glob("A_sel_time_r*.csv"))
    if not runs:
        return
    labels = read(d / "A_labels.csv")
    metas = [json.loads(p.with_suffix(".json").read_text()) for p in runs]
    per_run = [read(p) for p in runs]
    assert all(r["ok"] == "1" for rs in per_run for r in rs), "a selected signature failed to verify"
    print("## Selected signatures, timed\n")
    print(f"slh_time, {len(runs)} serial runs, k={metas[0]['k']} each; load before each run: "
          + ", ".join(str(m["load_before"][0]) for m in metas) + ". Per run: SLH min, Schnorr min. "
          "Median [min..max] over runs.\n")
    print("| signature | compressions | verify min us | Schnorr min us | fair weight | fit predicts |")
    print("|---|---|---|---|---|---|")
    for i, lab in enumerate(labels):
        slh = [float(rs[i]["slh_min_us"]) for rs in per_run]
        sch = [float(rs[i]["schnorr_min_us"]) for rs in per_run]
        fws = [SCHNORR_WEIGHT * a / b for a, b in zip(slh, sch)]
        print(f"| {lab['label']} | {lab['compressions']} | {st.median(slh):.2f} [{min(slh):.2f}..{max(slh):.2f}] | "
              f"{st.median(sch):.3f} | {st.median(fws):.1f} [{min(fws):.1f}..{max(fws):.1f}] | "
              f"{fmt(fw(int(lab['compressions'])))} |")
    print()


BENCH_RE = re.compile(r"BENCH round=(\d+) case=(\w) label=(\S+) slh_checks=(\d+) schnorr_checks=(\d+) "
                      r"witness=(\d+) budget_left=(-?\d+) input_min_ms=([\d.]+) input_med_ms=([\d.]+)")


def core_section(d):
    runs = sorted(d.glob("core_bench_run*.txt"))
    if not runs:
        return
    per = {}
    for p in runs:
        for line in p.read_text().splitlines():
            m = BENCH_RE.search(line)
            if m:
                key = (m[2], m[3])
                per.setdefault(key, {"slh": int(m[4]), "sch": int(m[5]), "wit": int(m[6]),
                                     "left": int(m[7]), "min": []})["min"].append(float(m[8]))
    t = per[("T", "taproot")]
    t_block = [4e6 / t["wit"] * x / 1e3 for x in t["min"]]
    t_med = st.median(t_block)
    sch_us = st.median(t["min"]) * 1e3 / t["sch"]
    print("## Block level (VerifyScript, ConnectBlock checker, no cache hits)\n")
    print(f"{len(runs)} process runs x rounds; per round the input's min of reps. Block = 4,000,000 / witness bytes "
          "x input time (every byte counted as witness, as in p2mr_pq_worstcase_bench).\n")
    print("| case | SLH checks | Schnorr checks | witness | budget left | input ms, median [min..max] | 4 MWU block s, median | vs Taproot |")
    print("|---|---|---|---|---|---|---|---|")
    for (case, label), v in sorted(per.items()):
        blocks = [4e6 / v["wit"] * x / 1e3 for x in v["min"]]
        print(f"| {case} {label} | {v['slh']} | {v['sch']} | {v['wit']:,} | {v['left']} | "
              f"{st.median(v['min']):.3f} [{min(v['min']):.3f}..{max(v['min']):.3f}] | {st.median(blocks):.3f} | "
              f"{100 * (st.median(blocks) / t_med - 1):+.1f}% |")
    print(f"\nIn-script Schnorr check (Taproot leaf): {sch_us:.2f} us. In-node fair weight of each A case = "
          f"50 x (input ms / 12) / Schnorr check: " + ", ".join(
              f"{label} {50 * st.median(v['min']) * 1e3 / v['slh'] / sch_us:.0f}"
              for (case, label), v in sorted(per.items()) if case == "A") + "\n")
    a_cases = sorted((int(label.rsplit("_", 1)[1]), st.median(v["min"]) * 1e3 / v["slh"])
                     for (case, label), v in per.items() if case == "A")
    (c_lo, us_lo), (c_hi, us_hi) = a_cases[0], a_cases[-1]
    slope = (us_hi - us_lo) / (c_hi - c_lo)
    cross = c_lo + (WEIGHT / SCHNORR_WEIGHT * sch_us - us_lo) / slope
    c_rand = next(v for (case, label), v in per.items() if case == "C" and label.startswith("random"))
    c_count = int(next(label for (case, label) in per if case == "C" and label.startswith("random")).rsplit("_", 1)[1])
    c_max_ms = st.median(c_rand["min"]) + c_rand["slh"] * slope * (THEORETICAL_MAX - c_count) / 1e3
    c_max_block = 4e6 / c_rand["wit"] * c_max_ms / 1e3
    print(f"Inferred from the two A cases: {slope * 1000:.1f} ns per compression inside VerifyScript. "
          f"An SLH-DSA check costs more than {WEIGHT // SCHNORR_WEIGHT} in-script Schnorr checks above "
          f"{cross:,.0f} compressions. Leaf C with {THEORETICAL_MAX}-compression signatures: "
          f"{c_max_ms:.2f} ms per input, {c_max_block:.3f} s per block, "
          f"{100 * (c_max_block / t_med - 1):+.1f}% vs Taproot.\n")


def main():
    d = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "results" / host_id() / "slh"
    lm, lsd = moments(LAYER)
    print(f"Model: one layer mean {lm:.2f}, sd {lsd:.2f}; E[max of 512] {expected_max(LAYER, 512):.1f}; "
          f"total mean {moments(TOTAL)[0]:.1f}, sd {moments(TOTAL)[1]:.1f}, max {THEORETICAL_MAX}.\n")
    fw = corpus_section(d)
    grind_section(d, fw)
    extrapolation_section(d, fw)
    ground_timing_section(d, fw)
    core_section(d)


if __name__ == "__main__":
    main()
