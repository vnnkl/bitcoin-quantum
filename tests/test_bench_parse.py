import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from bench_verify import BenchParseError, parse_bench_output, records_for  # noqa: E402

GOOD = """schnorr_us 11.74 (ok=1)
liboqs 0.16.0
ML-DSA-44 verify_us 17.52 ratio_vs_schnorr 1.49 fair_weight 74 (ok=1)
SLH_DSA_PURE_SHA2_128S verify_us 237.46 ratio_vs_schnorr 20.01 fair_weight 1000 (ok=1)
Falcon-padded-512 verify_us 19.36 ratio_vs_schnorr 1.63 fair_weight 82 (ok=1)
"""


class ParseBenchOutput(unittest.TestCase):
    def test_maps_liboqs_names_and_weights(self):
        parsed = parse_bench_output(GOOD)
        self.assertEqual([r["scheme"] for r in parsed[3]],
                         ["ML-DSA-44", "SLH-DSA-SHA2-128s", "Falcon-512"])
        recs = records_for(1, "strict", parsed, "h", {})
        self.assertEqual(recs[1]["assigned_weight"], 1100)
        self.assertEqual(recs[1]["fair_weight"], 1000)

    def test_ok_zero_is_recorded_not_dropped(self):
        parsed = parse_bench_output(GOOD.replace("fair_weight 82 (ok=1)", "fair_weight 82 (ok=0)"))
        self.assertFalse(records_for(1, "strict", parsed, "h", {})[2]["ok"])

    def test_unparseable_line_fails_loudly(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output(GOOD + "surprise line\n")

    def test_unknown_scheme_fails(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output(GOOD + "Dilithium9 verify_us 1.0 ratio_vs_schnorr 1.0 fair_weight 1 (ok=1)\n")

    def test_missing_scheme_fails(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output("\n".join(GOOD.splitlines()[:-1]))


if __name__ == "__main__":
    unittest.main()
