"""The P-521 bench pipeline also runs P-384 (same libraries, tools/p521/p521_bench.c built with
-DBENCH_CURVE=384) and secp384k1 (callebtc/secp384k1, tools/secp384k1). Each curve brings its own
op names, implementations and witness sizes for the budget."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_p521 as bp  # noqa: E402
import curves  # noqa: E402
import p521_budget as budget  # noqa: E402
import p521_report as rep  # noqa: E402

P384 = """impl openssl-nistp
version OpenSSL 3.6.5 29 Sep 2026
ec_method nistp384
rounds 101
op schnorr_bip340 batch 16 median_us 12.000 min_us 11.500
op p384_ecdsa_verify batch 4 median_us 90.000 min_us 85.000
op p384_schnorr_core batch 4 median_us 60.000 min_us 58.000
op p384_parse_compressed batch 4 median_us 12.000 min_us 11.000
"""

K384 = """impl secp384k1
version secp384k1 test
ec_method secp384k1
rounds 101
op schnorr_bip340 batch 16 median_us 12.000 min_us 11.500
op secp384k1_ecdsa_verify batch 8 median_us 30.000 min_us 29.000
op secp384k1_schnorr_verify batch 8 median_us 27.000 min_us 26.000
op secp384k1_parse_xonly batch 8 median_us 3.000 min_us 2.900
"""


def recs(text, curve, runs=3):
    out = []
    for run in range(1, runs + 1):
        p = bp.parse_bench_output(text, curves.CURVES[curve])
        out += bp.records_for(run, 0, p, "test-host", {"os": "x", "sources": {"bitcoin": "f0de87f0"}}, (1.0, 1.0))
    return out


class Config(unittest.TestCase):
    def test_three_curves_with_their_sizes(self):
        c = curves.CURVES
        self.assertEqual((c["p521"].sig, c["p521"].pubkey), (132, 67))
        self.assertEqual((c["p384"].sig, c["p384"].pubkey), (96, 49))
        self.assertEqual((c["secp384k1"].sig, c["secp384k1"].pubkey), (96, 48))

    def test_p521_keeps_its_artifact_names(self):
        self.assertEqual(curves.CURVES["p521"].artifact("awslc"), "awslc")
        self.assertEqual(curves.CURVES["p384"].artifact("awslc"), "p384-awslc")

    def test_curve_from_records(self):
        self.assertEqual(curves.curve_of_ops({"schnorr_bip340", "p384_schnorr_core"}).name, "p384")
        self.assertEqual(curves.curve_of_ops({"schnorr_bip340", "p521_schnorr_core"}).name, "p521")

    def test_fast_x86_is_p521_only_without_ecdsa(self):
        p521 = curves.CURVES["p521"]
        self.assertIn("fast-x86", p521.impls)
        self.assertEqual(p521.ec_method["fast-x86"], "fast-x86")
        self.assertNotIn(p521.ecdsa, p521.required_ops("fast-x86"))
        self.assertNotIn("fast-x86", curves.CURVES["p384"].impls)
        self.assertNotIn("fast-x86", curves.CURVES["secp384k1"].impls)


class Parse(unittest.TestCase):
    def test_p384_output_and_guard(self):
        c = curves.CURVES["p384"]
        p = bp.parse_bench_output(P384, c)
        bp.check_identity(p, "openssl-nistp", c)
        with self.assertRaises(bp.BenchParseError):
            bp.check_identity(bp.parse_bench_output(P384.replace("nistp384", "other"), c), "openssl-nistp", c)

    def test_p521_ops_are_not_p384_ops(self):
        with self.assertRaises(bp.BenchParseError):
            bp.parse_bench_output(P384, curves.CURVES["p521"])

    def test_secp384k1_output(self):
        c = curves.CURVES["secp384k1"]
        p = bp.parse_bench_output(K384, c)
        bp.check_identity(p, "secp384k1", c)
        self.assertIn("secp384k1_schnorr_verify", p["ops"])


class Report(unittest.TestCase):
    def test_p384_report_uses_p384_sizes(self):
        md = rep.render(recs(P384, "p384"))
        self.assertIn("# P-384 verify cost vs BIP-340 Schnorr", md)
        # 1 + (96+1+1) + (52+1) + (1+1) = 154 witness bytes at depth 0, budget 204
        self.assertIn("| P-384 ECC leaf, depth 0 | 154 | 204 |", md)
        self.assertIn("| P-384 ECC leaf, depth 1 | 186 | 236 |", md)
        # schnorr core + parse = 50 * 72 / 12 = 300
        self.assertIn("Schnorr core + parse 300 (openssl-nistp)", md)

    def test_headers_name_the_curve_with_a_measured_basis(self):
        md = rep.render(recs(P384, "p384"), 0.37, "test")
        self.assertEqual(md.count("| max P-384 cost c |"), 2)
        self.assertIn("when P-384 is charged the c", md)

    def test_secp384k1_report(self):
        md = rep.render(recs(K384, "secp384k1"))
        self.assertIn("# secp384k1 verify cost vs BIP-340 Schnorr", md)
        # x-only key: 1 + 98 + (1+49+1 + 1) + 2 = 153, budget 203
        self.assertIn("| secp384k1 ECC leaf, depth 0 | 153 | 203 |", md)
        self.assertIn("Schnorr verify + parse 125 (secp384k1)", md)

    def test_p521_report_unchanged(self):
        p521 = P384.replace("p384_", "p521_").replace("nistp384", "nistp521")
        md = rep.render(recs(p521, "p521"))
        self.assertIn("| P-521 ECC leaf, depth 0 | 208 | 258 |", md)


class Budget(unittest.TestCase):
    def test_sizes_for_curve(self):
        s = curves.CURVES["p384"].sizes()
        spend = budget.single_spend(1, s, "P-384")
        self.assertEqual((spend.witness_bytes, spend.budget), (186, 236))
        self.assertEqual(spend.name, "P-384 ECC leaf, depth 1")


if __name__ == "__main__":
    unittest.main()
