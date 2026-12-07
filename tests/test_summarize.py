import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import summarize as summarize_mod  # noqa: E402
from summarize import ASSIGNED_WEIGHTS, DatasetError, summarize  # noqa: E402


def make(variant="strict", runs=5, **overrides):
    """Seeded fixture: every scheme comfortably below its assigned weight."""
    fair = {"ML-DSA-44": 100, "SLH-DSA-SHA2-128s": 980, "Falcon-512": 80}
    fair.update(overrides.pop("fair", {}))
    records = []
    for run in range(1, runs + 1):
        for scheme, weight in ASSIGNED_WEIGHTS.items():
            records.append({
                "schema": 1, "host_id": "test-host", "run": run, "variant": variant,
                "scheme": scheme, "verify_us": round(fair[scheme] * 0.2, 2), "schnorr_us": 10.0,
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


def with_timing(records, scheme, verify_us, schnorr_us, fair_weight, **extra):
    return [{**r, "verify_us": verify_us, "schnorr_us": schnorr_us, "fair_weight": fair_weight, **extra}
            if r["scheme"] == scheme else r for r in records]


class RoundingAwareVerdict(unittest.TestCase):
    def test_printed_weight_at_limit_but_recomputed_over_is_violation(self):
        # Review case: 20.08 / 10.00 x 50 = 100.4, upstream prints 100 and the old check said OK.
        md, code = summarize(with_timing(make(), "Falcon-512", 20.08, 10.0, 100))
        self.assertEqual(code, 1)
        self.assertIn("100.4", md)

    def test_interval_straddling_assigned_is_inconclusive(self):
        md, code = summarize(with_timing(make(), "Falcon-512", 20.0, 10.0, 100))
        self.assertEqual(code, 2)
        self.assertIn("within rounding of the threshold", md)
        self.assertNotIn("VIOLATION", md)

    def test_clearly_below_is_ok_and_table_shows_one_decimal(self):
        md, code = summarize(make())
        self.assertEqual(code, 0)
        self.assertIn("| strict | Falcon-512 | 5 | 100 | 80.0 | 80.0 | 80.0 | +20.0 | OK |", md)

    def test_one_straddling_run_taints_the_scheme(self):
        records = make()
        records[2] = {**records[2], "verify_us": 20.0, "fair_weight": 100}
        _, code = summarize(records)
        self.assertEqual(code, 2)


class DatasetValidation(unittest.TestCase):
    def assert_invalid(self, records, reason):
        with self.assertRaisesRegex(DatasetError, reason):
            summarize(records)

    def test_ok_must_be_a_real_bool(self):
        records = make()
        records[0] = {**records[0], "ok": "false"}
        self.assert_invalid(records, "'ok'")

    def test_unsupported_schema_version(self):
        self.assert_invalid([{**r, "schema": 2} for r in make()], "'schema'")

    def test_missing_field(self):
        records = make()
        del records[0]["verify_us"]
        self.assert_invalid(records, "missing field 'verify_us'")

    def test_non_positive_or_non_finite_timings(self):
        for bad in (0, -1.0, float("nan"), float("inf"), "3.0", True):
            records = make()
            records[0] = {**records[0], "verify_us": bad}
            self.assert_invalid(records, "'verify_us'")

    def test_mixed_hosts(self):
        records = make()
        records[0] = {**records[0], "host_id": "other"}
        self.assert_invalid(records, "more than one host_id")

    def test_mixed_platform_blocks(self):
        records = make()
        records[0] = {**records[0], "platform": {"manifest_sha256": "x"}}
        self.assert_invalid(records, "more than one platform")

    def test_duplicate_row(self):
        records = make()
        self.assert_invalid(records + [dict(records[0])], "duplicate row")

    def test_disjoint_run_ids_across_schemes(self):
        records = [{**r, "run": r["run"] + 10} if r["scheme"] == "Falcon-512" else r for r in make()]
        self.assert_invalid(records, "not measured in the same runs")

    def test_fair_weight_zero_with_huge_verify_time(self):
        self.assert_invalid(with_timing(make(), "Falcon-512", 5000.0, 10.0, 1), "disagrees")

    def test_fair_weight_that_hides_a_violation(self):
        self.assert_invalid(with_timing(make(), "Falcon-512", 30.0, 10.0, 100), "disagrees")

    def test_assigned_weight_must_match_table(self):
        self.assert_invalid([{**r, "assigned_weight": 9999} for r in make()], "assigned_weight")

    def test_unknown_variant_and_scheme(self):
        self.assert_invalid([{**r, "variant": "turbo"} for r in make()], "'variant'")
        self.assert_invalid([{**r, "scheme": "Dilithium9"} for r in make()], "'scheme'")

    def test_scale_field_is_optional_but_checked(self):
        summarize(make())
        summarize([{**r, "scale": 2} for r in make()])
        self.assert_invalid([{**r, "scale": 0} for r in make()], "'scale'")
        self.assert_invalid([{**r, "scale": True} for r in make()], "'scale'")

    def test_order_field_is_optional_but_checked(self):
        summarize([{**r, "order": 0} for r in make()])
        self.assert_invalid([{**r, "order": 2} for r in make()], "'order'")

    def test_rounding_slack_accepts_printed_integer_weights(self):
        # 20.08 / 10.00 x 50 = 100.4 printed as 100 is legitimate bench output.
        summarize(with_timing(make(), "Falcon-512", 20.08, 10.0, 100))


class ExitCodes(unittest.TestCase):
    def run_cli(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "v.jsonl")
            with open(path, "w") as f:
                f.write(text)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                code = summarize_mod.main(["summarize.py", path])
            return code, err.getvalue()

    def lines(self, records):
        return "".join(json.dumps(r) + "\n" for r in records)

    def test_valid_dataset_exits_zero(self):
        self.assertEqual(self.run_cli(self.lines(make()))[0], 0)

    def test_invalid_dataset_exits_three_with_reason(self):
        code, err = self.run_cli(self.lines([{**r, "ok": "false"} for r in make()]))
        self.assertEqual(code, 3)
        self.assertIn("'ok'", err)

    def test_garbage_file_exits_three(self):
        self.assertEqual(self.run_cli("not json\n")[0], 3)

    def test_usage_error_exits_64(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(summarize_mod.main(["summarize.py"]), 64)

    def test_committed_results_still_validate(self):
        root = os.path.join(os.path.dirname(__file__), "..", "results")
        for host in os.listdir(root):
            path = os.path.join(root, host, "verify.jsonl")
            if os.path.exists(path):
                self.assertIn(summarize(summarize_mod.load_jsonl(path))[1], (0, 1, 2))


if __name__ == "__main__":
    unittest.main()
