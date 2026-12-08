import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_p521 as bp  # noqa: E402
import p521_report as rep  # noqa: E402

GOOD = """impl openssl-nistp
version OpenSSL 3.6.5 29 Sep 2026
ec_method nistp521
rounds 101
op schnorr_bip340 batch 16 median_us 12.000 min_us 11.500
op p521_ecdsa_verify batch 4 median_us 180.000 min_us 170.000
op p521_schnorr_core batch 4 median_us 120.000 min_us 115.000
op p521_parse_compressed batch 4 median_us 36.000 min_us 35.000
"""


def parsed(text=GOOD):
    return bp.parse_bench_output(text)


def records(runs=5, impl_scale=None):
    """Synthetic dataset: two implementations, `runs` runs; awslc is 0.9x openssl-nistp."""
    out = []
    for run in range(1, runs + 1):
        for order, impl in enumerate(("openssl-nistp", "awslc")):
            p = parsed(GOOD.replace("openssl-nistp", impl).replace("nistp521", bp.EC_METHOD[impl]))
            if impl == "awslc":
                for op, v in p["ops"].items():
                    if op != "schnorr_bip340":
                        v["median_us"] *= 0.9
            out += bp.records_for(run, order, p, "test-host", {"os": "x", "sources": {"bitcoin": "f0de87f0"}},
                                  (1.0, 1.5))
    return out


class Parse(unittest.TestCase):
    def test_good_output(self):
        p = parsed()
        self.assertEqual((p["impl"], p["ec_method"], p["rounds"]), ("openssl-nistp", "nistp521", 101))
        self.assertEqual(p["ops"]["p521_ecdsa_verify"], {"batch": 4, "median_us": 180.0, "min_us": 170.0})

    def test_missing_op_is_rejected(self):
        with self.assertRaises(bp.BenchParseError):
            parsed("\n".join(l for l in GOOD.splitlines() if "schnorr_core" not in l))

    def test_duplicate_and_unknown_lines_are_rejected(self):
        for bad in (GOOD + "rounds 5\n", GOOD + "op p521_ecdsa_verify batch 4 median_us 1 min_us 1\n",
                    GOOD + "garbage\n", GOOD.replace("p521_schnorr_core", "p521_other")):
            with self.assertRaises(bp.BenchParseError):
                parsed(bad)

    def test_zero_or_inverted_timing_is_rejected(self):
        for bad in (GOOD.replace("median_us 180.000", "median_us 0.000"),
                    GOOD.replace("min_us 170.000", "min_us 190.000")):
            with self.assertRaises(bp.BenchParseError):
                parsed(bad)

    def test_ec_method_guard(self):
        bp.check_identity(parsed(), "openssl-nistp")
        with self.assertRaises(bp.BenchParseError):
            bp.check_identity(parsed(GOOD.replace("nistp521", "generic")), "openssl-nistp")
        with self.assertRaises(bp.BenchParseError):
            bp.check_identity(parsed(), "openssl")


class Records(unittest.TestCase):
    def test_fair_cost_is_same_process_ratio(self):
        recs = bp.records_for(1, 0, parsed(), "h", {}, (1.0, 2.0))
        by_op = {r["op"]: r for r in recs}
        self.assertEqual(by_op["p521_ecdsa_verify"]["fair_cost"], 750.0)
        self.assertEqual(by_op["schnorr_bip340"]["fair_cost"], 50.0)
        self.assertEqual(by_op["p521_parse_compressed"]["load1_after"], 2.0)

    def test_order_rotates(self):
        impls = ("a", "b", "c")
        self.assertEqual([bp.impl_order(r, impls)[0] for r in (1, 2, 3, 4)], ["a", "b", "c", "a"])


class Report(unittest.TestCase):
    def test_sums_and_best(self):
        rows = rep.cost_rows(rep.per_run(records()))
        got = {(r[0], r[1]): r[3][0] for r in rows}
        self.assertAlmostEqual(got[("openssl-nistp", "p521_ecdsa_verify + parse")], 50 * 216 / 12)
        self.assertAlmostEqual(got[("awslc", "p521_schnorr_core")], 50 * 108 / 12)
        impl, fair = rep.best(rows, "p521_ecdsa_verify + parse")
        self.assertEqual(impl, "awslc")
        self.assertAlmostEqual(fair, 50 * 216 * 0.9 / 12)

    def test_render_mentions_budget_and_multiplier(self):
        md = rep.render(records(), 0.4399, "test")
        self.assertIn("| P-521 ECC leaf, depth 0 | 208 | 258 |", md)
        # awslc ECDSA+parse = 810 -> 810/258
        self.assertIn(f"{810 / 258:.2f}x", md)
        self.assertIn("measured, 0.4399", md)

    def test_summary_is_named_after_its_data(self):
        self.assertEqual(os.path.basename(rep.md_path("r/p521_rerun.jsonl")), "p521_rerun.md")
        self.assertEqual(os.path.basename(rep.md_path("r/p521.jsonl")), "p521.md")

    def test_invalid_datasets(self):
        recs = records()
        cases = [[], recs + recs[:1], [dict(recs[0], fair_cost=1.0)] + recs[1:],
                 [dict(recs[0], host_id="other")] + recs[1:], [dict(recs[0], median_us=True)] + recs[1:]]
        for bad in cases:
            with self.assertRaises(rep.ReportError):
                rep.validate(bad)


if __name__ == "__main__":
    unittest.main()
