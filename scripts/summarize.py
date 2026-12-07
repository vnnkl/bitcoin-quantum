#!/usr/bin/env python3
"""Turn verify.jsonl into a markdown verdict table. Pure: records in, (markdown, exit code) out."""
import json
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
# Only builds the consensus guard accepts decide the exit code; "native" is informational.
CONSENSUS_VARIANTS = {"strict"}

OK, VIOLATION, INCONCLUSIVE = "OK", "VIOLATION", "INCONCLUSIVE"
EXIT_CODES = {OK: 0, VIOLATION: 1, INCONCLUSIVE: 2}


def _verdict(rows):
    """Return (verdict, reason) for the records of one (variant, scheme)."""
    good = [r for r in rows if r["ok"]]
    weight = ASSIGNED_WEIGHTS[rows[0]["scheme"]] if rows else None
    if good and max(r["fair_weight"] for r in good) > weight:
        return VIOLATION, "max fair weight exceeds assigned"
    if not rows:
        return INCONCLUSIVE, "scheme missing"
    if len(good) < len(rows):
        return INCONCLUSIVE, "verify failed in %d run(s)" % (len(rows) - len(good))
    if len({r["run"] for r in good}) < MIN_RUNS:
        return INCONCLUSIVE, "fewer than %d runs" % MIN_RUNS
    return OK, ""


def _row(variant, scheme, rows):
    verdict, reason = _verdict(rows)
    assigned = ASSIGNED_WEIGHTS[scheme]
    fair = [r["fair_weight"] for r in rows if r["ok"]]
    if fair:
        med = statistics.median(fair)
        stats = [f"{med:g}", str(min(fair)), str(max(fair)), f"{assigned - max(fair):+d}"]
    else:
        stats = ["-"] * 4
    cells = [variant, scheme, str(len({r["run"] for r in rows})), str(assigned), *stats, verdict]
    return verdict, reason, "| " + " | ".join(cells) + " |"


def summarize(records):
    """records: list of dicts (parsed JSONL). Returns (markdown, exit_code)."""
    if not records:
        return "# pq-bench summary\n\nNo records.\n", EXIT_CODES[INCONCLUSIVE]
    groups = defaultdict(list)
    for r in records:
        groups[(r["variant"], r["scheme"])].append(r)
    variants = sorted({v for v, _ in groups})
    first = records[0]
    lines = [
        "# pq-bench summary",
        "",
        f"Host: `{first['host_id']}`. Fair weight = 50 x verify_us(PQ) / verify_us(Schnorr). "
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
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main(argv):
    if len(argv) != 2:
        print("usage: summarize.py results/<host_id>/verify.jsonl", file=sys.stderr)
        return 64
    markdown, code = summarize(load_jsonl(argv[1]))
    sys.stdout.write(markdown)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
