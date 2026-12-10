"""tools/secp/schnorr_pool_bench: output shape, when scripts/build_p521.sh has built it."""
import os
import re
import subprocess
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


if __name__ == "__main__":
    unittest.main()
