import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from summarize import ASSIGNED_WEIGHTS, summarize  # noqa: E402


def make(variant="strict", runs=5, **overrides):
    """Seeded fixture: every scheme comfortably below its assigned weight."""
    fair = {"ML-DSA-44": 100, "SLH-DSA-SHA2-128s": 980, "Falcon-512": 80}
    fair.update(overrides.pop("fair", {}))
    records = []
    for run in range(1, runs + 1):
        for scheme, weight in ASSIGNED_WEIGHTS.items():
            records.append({
                "schema": 1, "host_id": "test-host", "run": run, "variant": variant,
                "scheme": scheme, "verify_us": 1.0, "schnorr_us": 1.0,
                "fair_weight": fair[scheme], "assigned_weight": weight, "ok": True,
                "platform": {},
            })
    return records


class SummarizeControls(unittest.TestCase):
    def test_clean_data_is_ok(self):
        md, code = summarize(make())
        self.assertEqual(code, 0)
        self.assertNotIn("VIOLATION", md)
        self.assertNotIn("INCONCLUSIVE", md)

    def test_fair_weight_over_assigned_is_violation(self):
        md, code = summarize(make(fair={"Falcon-512": 101}))
        self.assertEqual(code, 1)
        self.assertIn("VIOLATION", md)
        self.assertIn("-1", md)  # margin shows the shortfall

    def test_two_runs_is_inconclusive(self):
        md, code = summarize(make(runs=2))
        self.assertEqual(code, 2)
        self.assertIn("INCONCLUSIVE", md)
        self.assertIn("fewer than 5 runs", md)

    def test_failed_verify_is_inconclusive(self):
        records = make()
        records[3] = {**records[3], "ok": False}
        md, code = summarize(records)
        self.assertEqual(code, 2)
        self.assertIn("verify failed", md)

    def test_missing_scheme_is_inconclusive(self):
        records = [r for r in make() if r["scheme"] != "Falcon-512"]
        md, code = summarize(records)
        self.assertEqual(code, 2)
        self.assertIn("scheme missing", md)

    def test_violation_outranks_inconclusive(self):
        records = [
            {**r, "ok": False} if r["scheme"] == "Falcon-512" and r["run"] == 1 else r
            for r in make(fair={"ML-DSA-44": 151})
        ]
        _, code = summarize(records)
        self.assertEqual(code, 1)

    def test_native_violation_does_not_fail_run(self):
        md, code = summarize(make() + make(variant="native", fair={"Falcon-512": 101}))
        self.assertEqual(code, 0)
        self.assertIn("VIOLATION", md)  # still shown in the table

    def test_native_only_is_inconclusive(self):
        md, code = summarize(make(variant="native"))
        self.assertEqual(code, 2)
        self.assertIn("no consensus variant", md)

    def test_does_not_mutate_input(self):
        records = make()
        before = [dict(r) for r in records]
        summarize(records)
        self.assertEqual(records, before)


if __name__ == "__main__":
    unittest.main()
