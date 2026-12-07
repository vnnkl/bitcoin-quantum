#!/usr/bin/env python3
"""Turn verify.jsonl into a markdown verdict table. Pure: records in, (markdown, exit code) out.

Exit codes: 0 OK, 1 VIOLATION, 2 INCONCLUSIVE, 3 invalid dataset, 64 usage.
"""
import json
import math
import statistics
import sys
from collections import defaultdict

# Single source of truth for the prototype's assigned validation weights.
ASSIGNED_WEIGHTS = {
    "ML-DSA-44": 150,
    "SLH-DSA-SHA2-128s": 1100,
    "Falcon-512": 100,
}
MIN_RUNS = 5
# Validation-budget charge per signature check that the fair weight scales to.
BUDGET_PER_CHECK = 50
# Timings are printed to 0.01 us, so each carries +/-0.005 us of rounding.
TIMING_HALF_STEP_US = 0.005
SCHEMA = 1
KNOWN_VARIANTS = ("strict", "native")
# Only builds the consensus guard accepts decide the exit code; "native" is informational.
CONSENSUS_VARIANTS = {"strict"}

OK, VIOLATION, INCONCLUSIVE = "OK", "VIOLATION", "INCONCLUSIVE"
EXIT_CODES = {OK: 0, VIOLATION: 1, INCONCLUSIVE: 2}
EXIT_INVALID_DATA = 3
EXIT_USAGE = 64


class DatasetError(Exception):
    """The input is not a well-formed dataset; no verdict may be drawn from it."""


def fair_interval(verify_us, schnorr_us):
    """(point, low, high) fair weight, with low/high carrying the input timing rounding."""
    h = TIMING_HALF_STEP_US
    return (BUDGET_PER_CHECK * verify_us / schnorr_us,
            BUDGET_PER_CHECK * (verify_us - h) / (schnorr_us + h),
            BUDGET_PER_CHECK * (verify_us + h) / (schnorr_us - h))


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_timing(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v > 0


FIELD_CHECKS = {
    "schema": (lambda v: v == SCHEMA and _is_int(v), f"must be the integer {SCHEMA}"),
    "host_id": (lambda v: isinstance(v, str) and v, "must be a non-empty string"),
    "run": (lambda v: _is_int(v) and v >= 1, "must be an integer >= 1"),
    "variant": (lambda v: v in KNOWN_VARIANTS, f"must be one of {KNOWN_VARIANTS}"),
    "scheme": (lambda v: v in ASSIGNED_WEIGHTS, f"must be one of {sorted(ASSIGNED_WEIGHTS)}"),
    "verify_us": (_is_timing, "must be a finite positive number"),
    "schnorr_us": (_is_timing, "must be a finite positive number"),
    "fair_weight": (lambda v: _is_int(v) and v > 0, "must be a positive integer"),
    "assigned_weight": (_is_int, "must be an integer"),
    "ok": (lambda v: isinstance(v, bool), "must be a real boolean"),
    "platform": (lambda v: isinstance(v, dict), "must be an object"),
}


def _check_record(i, r):
    where = f"record {i + 1}"
    if not isinstance(r, dict):
        raise DatasetError(f"{where}: not an object")
    for field, (valid, requirement) in FIELD_CHECKS.items():
        if field not in r:
            raise DatasetError(f"{where}: missing field {field!r}")
        if not valid(r[field]):
            raise DatasetError(f"{where}: field {field!r} {requirement}, got {r[field]!r}")
    if "order" in r and not (_is_int(r["order"]) and r["order"] in (0, 1)):
        raise DatasetError(f"{where}: field 'order' must be 0 or 1, got {r['order']!r}")
    if "scale" in r and not (_is_int(r["scale"]) and r["scale"] >= 1):
        raise DatasetError(f"{where}: field 'scale' must be an integer >= 1, got {r['scale']!r}")
    if r["assigned_weight"] != ASSIGNED_WEIGHTS[r["scheme"]]:
        raise DatasetError(f"{where}: assigned_weight {r['assigned_weight']} != "
                           f"{ASSIGNED_WEIGHTS[r['scheme']]} for {r['scheme']}")
    point, low, high = fair_interval(r["verify_us"], r["schnorr_us"])
    # fair_weight is printed rounded to an integer from unrounded timings: allow that plus input rounding.
    tolerance = max(1.0, 0.5 + max(high - point, point - low))
    if abs(r["fair_weight"] - point) > tolerance:
        raise DatasetError(f"{where}: fair_weight {r['fair_weight']} disagrees with "
                           f"{BUDGET_PER_CHECK} x {r['verify_us']} / {r['schnorr_us']} = {point:.2f}")


def validate(records):
    """Raise DatasetError unless records form one coherent dataset."""
    if not isinstance(records, list):
        raise DatasetError("dataset is not a list of records")
    for i, r in enumerate(records):
        _check_record(i, r)
    if len({r["host_id"] for r in records}) > 1:
        raise DatasetError("records come from more than one host_id")
    if any(r["platform"] != records[0]["platform"] for r in records):
        raise DatasetError("records carry more than one platform/manifest block")
    seen = set()
    for r in records:
        key = (r["run"], r["variant"], r["scheme"])
        if key in seen:
            raise DatasetError(f"duplicate row for run {key[0]}, variant {key[1]}, scheme {key[2]}")
        seen.add(key)
    runs = defaultdict(lambda: defaultdict(set))
    for run, variant, scheme in seen:
        runs[variant][scheme].add(run)
    for variant, by_scheme in runs.items():
        if len({frozenset(v) for v in by_scheme.values()}) > 1:
            raise DatasetError(f"variant {variant}: schemes were not measured in the same runs")


def _verdict(rows, assigned):
    """Return (verdict, reason) for the records of one (variant, scheme)."""
    good = [r for r in rows if r["ok"]]
    intervals = [fair_interval(r["verify_us"], r["schnorr_us"]) for r in good]
    if any(low > assigned for _, low, _ in intervals):
        return VIOLATION, "recomputed fair weight exceeds assigned"
    if not rows:
        return INCONCLUSIVE, "scheme missing"
    if len(good) < len(rows):
        return INCONCLUSIVE, "verify failed in %d run(s)" % (len(rows) - len(good))
    if len({r["run"] for r in good}) < MIN_RUNS:
        return INCONCLUSIVE, "fewer than %d runs" % MIN_RUNS
    if any(high > assigned for _, _, high in intervals):
        return INCONCLUSIVE, "within rounding of the threshold"
    return OK, ""


def _row(variant, scheme, rows):
    assigned = ASSIGNED_WEIGHTS[scheme]
    verdict, reason = _verdict(rows, assigned)
    fair = [fair_interval(r["verify_us"], r["schnorr_us"])[0] for r in rows if r["ok"]]
    if fair:
        stats = [f"{statistics.median(fair):.1f}", f"{min(fair):.1f}", f"{max(fair):.1f}",
                 f"{assigned - max(fair):+.1f}"]
    else:
        stats = ["-"] * 4
    cells = [variant, scheme, str(len({r["run"] for r in rows})), str(assigned), *stats, verdict]
    return verdict, reason, "| " + " | ".join(cells) + " |"


def summarize(records):
    """records: list of dicts (parsed JSONL). Returns (markdown, exit_code).

    Raises DatasetError if the records are not a valid dataset.
    """
    validate(records)
    if not records:
        return "# pq-bench summary\n\nNo records.\n", EXIT_CODES[INCONCLUSIVE]
    groups = defaultdict(list)
    for r in records:
        groups[(r["variant"], r["scheme"])].append(r)
    variants = sorted({v for v, _ in groups})
    lines = [
        "# pq-bench summary",
        "",
        f"Host: `{records[0]['host_id']}`. Fair weight = {BUDGET_PER_CHECK} x verify_us(PQ) / verify_us(Schnorr), "
        "recomputed from the logged timings (each +/-0.005 us). "
        "Margin = assigned - max fair weight (negative means the assigned weight is too low).",
        "",
        "| variant | scheme | runs | assigned | median | min | max | margin | verdict |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    verdicts, notes = [], []
    for variant in variants:
        for scheme in ASSIGNED_WEIGHTS:
            verdict, reason, line = _row(variant, scheme, groups.get((variant, scheme), []))
            if variant in CONSENSUS_VARIANTS:
                verdicts.append(verdict)
            lines.append(line)
            if reason:
                notes.append(f"- {variant} / {scheme}: {verdict}, {reason}")
    if not verdicts:
        notes.append("- no consensus variant (strict) in the input")
        verdicts.append(INCONCLUSIVE)
    if notes:
        lines += ["", *notes]
    code = EXIT_CODES[VIOLATION if VIOLATION in verdicts else INCONCLUSIVE if INCONCLUSIVE in verdicts else OK]
    return "\n".join(lines) + "\n", code


def load_jsonl(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]
    except (OSError, ValueError) as e:
        raise DatasetError(f"cannot read {path}: {e}")


def main(argv):
    if len(argv) != 2:
        print("usage: summarize.py results/<host_id>/verify.jsonl", file=sys.stderr)
        return EXIT_USAGE
    try:
        markdown, code = summarize(load_jsonl(argv[1]))
    except DatasetError as e:
        print(f"INVALID DATASET: {e}", file=sys.stderr)
        return EXIT_INVALID_DATA
    sys.stdout.write(markdown)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
