"""tools/secp/schnorr_pool_bench and tools/slh/slh_pool: output shape and argument checks, when
scripts/build_p521.sh and scripts/build_slh_tools.sh have built them."""
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINE = re.compile(r"^op (checksig|verify) pool (\d+) median_us (\d+\.\d+) min_us (\d+\.\d+) vs_fixed (\d+\.\d+)$")


class PoolBench(unittest.TestCase):
    def setUp(self):
        p521_dir = os.environ.get("P521_DIR", os.path.join(ROOT, "build", "p521"))
        self.binary = os.path.join(p521_dir, "bin", "schnorr_pool_bench")
        if not os.access(self.binary, os.X_OK):
            self.skipTest(f"{self.binary} not built; run P521_IMPLS= scripts/build_p521.sh")

    def test_two_ops_times_four_pools(self):
        p = subprocess.run([self.binary, "3"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        head, *lines = p.stdout.splitlines()
        self.assertEqual(head, "rounds 3 batch 64")
        rows = [LINE.match(line) for line in lines]
        self.assertTrue(all(rows), p.stdout)
        self.assertEqual([(m[1], int(m[2])) for m in rows],
                         [(op, n) for op in ("checksig", "verify") for n in (1, 64, 1024, 16384)])
        for m in rows:
            self.assertLessEqual(float(m[4]), float(m[3]))          # min <= median
            if m[2] == "1":
                self.assertEqual(m[5], "1.0000")                     # each op is relative to its own fixed vector

    def test_rejects_bad_round_counts(self):
        for arg in ("0", "x", "100002"):
            self.assertEqual(subprocess.run([self.binary, arg], capture_output=True).returncode, 64)


class SlhPool(unittest.TestCase):
    def setUp(self):
        slh = os.path.join(os.environ.get("BUILD_DIR", os.path.join(ROOT, "build")), "slh")
        self.binary, self.slhx = os.path.join(slh, "slh_pool"), os.path.join(slh, "slhx")
        if not (os.access(self.binary, os.X_OK) and os.access(self.slhx, os.X_OK)):
            self.skipTest(f"{self.binary} not built; run scripts/build_slh_tools.sh")

    def test_usage(self):
        self.assertEqual(subprocess.run([self.binary], capture_output=True).returncode, 64)
        self.assertEqual(subprocess.run([self.binary, "/nonexistent", "21"], capture_output=True).returncode, 64)

    def test_reports_both_passes_over_the_same_records(self):
        with tempfile.TemporaryDirectory() as d:
            recs = os.path.join(d, "recs.bin")
            subprocess.run([self.slhx, "gen", "5000", "3", recs], check=True, capture_output=True)
            p = subprocess.run([self.binary, recs, "3"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        m = re.match(r"^records 3 k 3 ok 1 fixed_us (\d+\.\d+) cycled_us (\d+\.\d+) cycled_vs_fixed (\d+\.\d+)$",
                     p.stdout.strip())
        self.assertTrue(m, p.stdout)
        self.assertAlmostEqual(float(m[2]) / float(m[1]), float(m[3]), places=2)


if __name__ == "__main__":
    unittest.main()
