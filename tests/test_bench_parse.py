import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from bench_verify import BenchParseError, parse_args, parse_bench_output, records_for, variant_order  # noqa: E402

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
        recs = records_for(1, "strict", 0, parsed, "h", {})
        self.assertEqual(recs[1]["assigned_weight"], 1100)
        self.assertEqual(recs[1]["fair_weight"], 1000)

    def test_ok_zero_is_recorded_not_dropped(self):
        parsed = parse_bench_output(GOOD.replace("fair_weight 82 (ok=1)", "fair_weight 82 (ok=0)"))
        self.assertFalse(records_for(1, "strict", 0, parsed, "h", {})[2]["ok"])

    def test_schnorr_ok_zero_is_recorded_not_dropped(self):
        parsed = parse_bench_output(GOOD.replace("schnorr_us 11.74 (ok=1)", "schnorr_us 11.74 (ok=0)"))
        self.assertFalse(parsed[1])
        self.assertTrue(all(not r["ok"] for r in records_for(1, "strict", 0, parsed, "h", {})))

    def test_unparseable_line_fails_loudly(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output(GOOD + "surprise line\n")

    def test_unknown_scheme_fails(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output(GOOD + "Dilithium9 verify_us 1.0 ratio_vs_schnorr 1.0 fair_weight 1 (ok=1)\n")

    def test_missing_scheme_fails(self):
        with self.assertRaises(BenchParseError):
            parse_bench_output("\n".join(GOOD.splitlines()[:-1]))

    def test_duplicate_schnorr_line_is_an_error(self):
        with self.assertRaisesRegex(BenchParseError, "duplicate schnorr"):
            parse_bench_output(GOOD + "schnorr_us 11.74 (ok=0)\n")

    def test_duplicate_version_line_is_an_error(self):
        with self.assertRaisesRegex(BenchParseError, "duplicate liboqs"):
            parse_bench_output(GOOD + "liboqs 0.16.0\n")

    def test_duplicate_scheme_line_is_an_error(self):
        dup = "Falcon-padded-512 verify_us 19.36 ratio_vs_schnorr 1.63 fair_weight 82 (ok=1)\n"
        with self.assertRaisesRegex(BenchParseError, "duplicate scheme"):
            parse_bench_output(GOOD + dup)

    def test_missing_schnorr_or_version_is_an_error(self):
        for drop in (0, 1):
            lines = GOOD.splitlines()
            del lines[drop]
            with self.assertRaises(BenchParseError):
                parse_bench_output("\n".join(lines))

    def test_zero_timings_are_errors(self):
        for bad in (GOOD.replace("schnorr_us 11.74", "schnorr_us 0.00"),
                    GOOD.replace("verify_us 17.52", "verify_us 0.00")):
            with self.assertRaisesRegex(BenchParseError, "positive"):
                parse_bench_output(bad)

    def test_negative_and_non_finite_timings_are_errors(self):
        for token in ("-3.00", "nan", "inf"):
            with self.assertRaises(BenchParseError):
                parse_bench_output(GOOD.replace("verify_us 17.52", f"verify_us {token}"))


class CommandLine(unittest.TestCase):
    def parse(self, *args):
        return parse_args(["bench_verify.py", *args])

    def rejected(self, *args):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.parse(*args)

    def test_defaults(self):
        ns = self.parse()
        self.assertEqual((ns.runs, ns.scale), (5, 2))

    def test_runs_must_be_positive(self):
        for bad in ("0", "-1", "x"):
            self.rejected("--runs", bad)

    def test_scale_bounds(self):
        self.assertEqual(self.parse("--scale", "107374").scale, 107374)
        self.assertEqual(self.parse("--scale", "1").scale, 1)
        for bad in ("0", "107375", "-5"):
            self.rejected("--scale", bad)

    def test_bare_filename_out_is_accepted(self):
        self.assertEqual(self.parse("--out", "verify.jsonl").out, "verify.jsonl")

    def test_out_parent_is_created_if_creatable(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "a", "b", "v.jsonl")
            self.assertEqual(self.parse("--out", target).out, target)

    def test_out_under_a_file_or_a_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = os.path.join(tmp, "file")
            open(blocker, "w").close()
            self.rejected("--out", os.path.join(blocker, "v.jsonl"))
            self.rejected("--out", tmp)


class RunOrder(unittest.TestCase):
    def test_odd_runs_strict_first_even_native_first(self):
        self.assertEqual(variant_order(1), ("strict", "native"))
        self.assertEqual(variant_order(2), ("native", "strict"))
        self.assertEqual(variant_order(3), ("strict", "native"))

    def test_record_carries_scale(self):
        parsed = parse_bench_output(GOOD)
        self.assertEqual({r["scale"] for r in records_for(1, "strict", 0, parsed, "h", {}, scale=7)}, {7})

    def test_record_carries_order(self):
        parsed = parse_bench_output(GOOD)
        self.assertEqual({r["order"] for r in records_for(2, "strict", 1, parsed, "h", {})}, {1})


if __name__ == "__main__":
    unittest.main()
