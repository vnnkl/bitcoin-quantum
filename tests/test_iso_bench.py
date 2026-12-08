import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_iso as bi  # noqa: E402

C_OUT = """impl sqisign-c-arm64
scheme sqisign_verify SQIsign_p324_3 pk 83 sig 200
rounds 101
per_sig_median_us sqisign_verify 1720.958 1851.041
op schnorr_bip340 batch 16 median_us 14.255 min_us 13.940
op sqisign_verify batch 1 median_us 1775.709 min_us 1694.833
"""

RS_OUT = """impl sqisign-rs
scheme sqisign_verify SQIsign_p324_3 pk 83 sig 200
scheme sqisign_compact_verify SQIsign_p324_3_compact pk 84 sig 139
scheme sqisign_compact_fast_verify SQIsign_p324_3_compact pk 84 sig 139
rounds 101
per_sig_median_us sqisign_verify 2257.458 2353.875
per_sig_median_us sqisign_compact_verify 14562.625 14854.917
per_sig_median_us sqisign_compact_fast_verify 5870.875 5949.458
op schnorr_bip340 batch 16 median_us 14.669 min_us 14.349
op sqisign_verify batch 1 median_us 2328.333 min_us 2242.750
op sqisign_compact_verify batch 1 median_us 14786.167 min_us 14509.958
op sqisign_compact_fast_verify batch 1 median_us 5922.667 min_us 5833.375
"""


class Parse(unittest.TestCase):
    def test_c_output(self):
        p = bi.parse_bench_output(C_OUT)
        self.assertEqual((p["impl"], p["rounds"]), ("sqisign-c-arm64", 101))
        self.assertEqual(p["schemes"]["sqisign_verify"], {"name": "SQIsign_p324_3", "pk": 83, "sig": 200})
        self.assertEqual(p["ops"]["sqisign_verify"]["median_us"], 1775.709)
        self.assertEqual(p["per_sig"]["sqisign_verify"], (1720.958, 1851.041))

    def test_rs_output_has_three_schemes(self):
        p = bi.parse_bench_output(RS_OUT)
        self.assertEqual(set(p["schemes"]), {"sqisign_verify", "sqisign_compact_verify", "sqisign_compact_fast_verify"})
        self.assertEqual(p["schemes"]["sqisign_compact_verify"]["sig"], 139)

    def test_unknown_line_is_rejected(self):
        with self.assertRaises(bi.BenchParseError):
            bi.parse_bench_output(C_OUT + "garbage\n")

    def test_op_without_scheme_is_rejected(self):
        with self.assertRaises(bi.BenchParseError):
            bi.parse_bench_output(C_OUT.replace("scheme sqisign_verify SQIsign_p324_3 pk 83 sig 200\n", ""))

    def test_missing_baseline_is_rejected(self):
        with self.assertRaises(bi.BenchParseError):
            bi.parse_bench_output(C_OUT.replace("op schnorr_bip340 batch 16 median_us 14.255 min_us 13.940\n", ""))

    def test_nonpositive_timing_is_rejected(self):
        with self.assertRaises(bi.BenchParseError):
            bi.parse_bench_output(C_OUT.replace("median_us 1775.709", "median_us 0"))


class Records(unittest.TestCase):
    def test_fair_cost_is_same_process_ratio(self):
        recs = bi.records_for(1, 0, bi.parse_bench_output(C_OUT), "h", {})
        self.assertEqual(len(recs), 1)
        r = recs[0]
        self.assertAlmostEqual(r["fair_cost"], 50 * 1775.709 / 14.255)
        self.assertEqual((r["pk"], r["sig"], r["op"], r["impl"]), (83, 200, "sqisign_verify", "sqisign-c-arm64"))


class Report(unittest.TestCase):
    def records(self):
        recs = []
        for run in (1, 2, 3):
            recs += bi.records_for(run, 0, bi.parse_bench_output(C_OUT), "h", {"cpu": "test"})
            recs += bi.records_for(run, 1, bi.parse_bench_output(RS_OUT), "h", {"cpu": "test"})
        return recs

    def test_one_row_per_impl_and_op(self):
        md = bi.render(self.records())
        rows = [line for line in md.splitlines() if line.startswith("| sqisign-")]
        self.assertEqual(len(rows), 4)

    def test_budget_row_uses_scheme_sizes(self):
        md = bi.render(self.records())
        # standard level I, depth 1: budget 375 (see test_p521_budget)
        self.assertIn("| 343 / 375 |", md)
        # compact: 84 + 139 B, depth 1 -> 315
        self.assertIn("| 283 / 315 |", md)


if __name__ == "__main__":
    unittest.main()
