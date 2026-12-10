import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import bench_p521 as bp  # noqa: E402
import curves  # noqa: E402
import p521_report as rep  # noqa: E402

P384 = curves.CURVES["p384"]

FAST_OUT = """impl fast
version p384-fast test
ec_method fast
rounds 101
op schnorr_bip340 batch 16 median_us 14.000 min_us 13.800
op p384_schnorr_core batch 4 median_us 28.000 min_us 27.500
op p384_parse_compressed batch 4 median_us 3.000 min_us 2.900
"""


class P384FastBenchFormat(unittest.TestCase):
    def test_fast_output_parses_without_ecdsa(self):
        p = bp.parse_bench_output(FAST_OUT, P384)
        bp.check_identity(p, "fast", P384)
        self.assertEqual(set(p["ops"]), {"schnorr_bip340", "p384_schnorr_core", "p384_parse_compressed"})
        self.assertEqual(P384.artifact("fast"), "p384-fast")

    def test_fast_only_report_renders(self):
        p = bp.parse_bench_output(FAST_OUT, P384)
        recs = bp.records_for(1, 0, p, "test-host", {"os": "x", "sources": {"bitcoin": "f0de87f0"}}, (1.0, 1.0))
        md = rep.render(recs)
        self.assertIn("Schnorr core + parse 111 (fast).", md)


class P384FastPortableFormat(unittest.TestCase):
    def test_portable_output_parses_and_is_checked(self):
        out = FAST_OUT.replace("impl fast", "impl fast-portable").replace("ec_method fast",
                                                                          "ec_method fast-portable")
        p = bp.parse_bench_output(out, P384)
        bp.check_identity(p, "fast-portable", P384)
        self.assertIn("fast-portable", P384.impls)
        self.assertEqual(P384.artifact("fast-portable"), "p384-fast-portable")

    def test_default_binary_cannot_pass_as_portable(self):
        p = bp.parse_bench_output(FAST_OUT, P384)
        with self.assertRaises(bp.BenchParseError):
            bp.check_identity(p, "fast-portable", P384)


class P384FastDifferential(unittest.TestCase):
    def test_differential_against_openssl(self):
        p521_dir = os.environ.get("P521_DIR", os.path.join(ROOT, "build", "p521"))
        binary = os.path.join(p521_dir, "bin", "test_p384_fast")
        if not os.access(binary, os.X_OK):
            self.skipTest(f"{binary} not built; run P521_IMPLS=fast scripts/build_p521.sh")
        proc = subprocess.run([binary], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
