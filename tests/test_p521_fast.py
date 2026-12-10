import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import bench_p521 as bp  # noqa: E402
import p521_report as rep  # noqa: E402

FAST_OUT = """impl fast
version p521-fast test
ec_method fast
rounds 101
op schnorr_bip340 batch 16 median_us 14.000 min_us 13.800
op p521_schnorr_core batch 4 median_us 40.000 min_us 39.000
op p521_parse_compressed batch 4 median_us 5.000 min_us 4.800
"""


class FastBenchFormat(unittest.TestCase):
    def test_fast_output_parses_without_ecdsa(self):
        p = bp.parse_bench_output(FAST_OUT)
        bp.check_identity(p, "fast")
        self.assertEqual(set(p["ops"]), {"schnorr_bip340", "p521_schnorr_core", "p521_parse_compressed"})

    def test_fast_only_report_renders(self):
        p = bp.parse_bench_output(FAST_OUT)
        recs = bp.records_for(1, 0, p, "test-host", {"os": "x", "sources": {"bitcoin": "f0de87f0"}}, (1.0, 1.0))
        md = rep.render(recs)
        self.assertIn("Schnorr core + parse 161 (fast).", md)


class FastPortableFormat(unittest.TestCase):
    """fast-portable is the same verifier built with -DP521_FAST_PORTABLE: plain 64-bit C on every
    CPU, the code x86_64 runs. It is its own impl so arm64 reports show both."""

    def test_portable_output_parses_and_is_checked(self):
        out = FAST_OUT.replace("impl fast", "impl fast-portable").replace("ec_method fast",
                                                                          "ec_method fast-portable")
        p = bp.parse_bench_output(out)
        bp.check_identity(p, "fast-portable")
        self.assertIn("fast-portable", bp.IMPLS)
        self.assertIn("fast-portable", rep.IMPL_ORDER)

    def test_neon_binary_cannot_pass_as_portable(self):
        p = bp.parse_bench_output(FAST_OUT)
        with self.assertRaises(Exception):
            bp.check_identity(p, "fast-portable")


class FastDifferential(unittest.TestCase):
    def test_differential_against_openssl(self):
        p521_dir = os.environ.get("P521_DIR", os.path.join(ROOT, "build", "p521"))
        binary = os.path.join(p521_dir, "bin", "test_p521_fast")
        if not os.access(binary, os.X_OK):
            self.skipTest(f"{binary} not built; run P521_IMPLS=fast scripts/build_p521.sh")
        proc = subprocess.run([binary], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
