import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import bench_verify  # noqa: E402
import manifest as m  # noqa: E402
from tests.test_bench_parse import GOOD  # noqa: E402


class FakeBuild(unittest.TestCase):
    """A build dir with a real manifest and shell-script 'bench binaries' that print canned output."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.build = os.path.join(tmp.name, "build")
        self.out = os.path.join(tmp.name, "out", "verify.jsonl")
        os.makedirs(os.path.join(self.build, "bin"))
        self.manifest = os.path.join(self.build, "manifest.json")
        for name, commit in (("liboqs", "a" * 40), ("bitcoin", "b" * 40), ("bitcoin-pq-softfork", "c" * 40)):
            m.main(["m", "source", self.manifest, name, "url", commit])
        m.main(["m", "set", self.manifest, "compiler", "fake cc 9"])
        m.main(["m", "set", self.manifest, "liboqs_version", "0.16.0"])
        for variant in bench_verify.VARIANTS:
            self.install(variant, GOOD)

    def install(self, variant, stdout):
        path = os.path.join(self.build, "bin", f"pq_verify_bench_{variant}")
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\ncat <<'EOF'\n{stdout}EOF\n")
        os.chmod(path, 0o755)
        m.record(self.manifest, f"bench-{variant}", f"bin/pq_verify_bench_{variant}", ["fake"])

    def run_main(self, *args, build=None):
        env = {"BUILD_DIR": build or self.build}
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
            return bench_verify.main(["bench_verify.py", "--out", self.out, *args])

    def records(self):
        with open(self.out) as f:
            return [json.loads(line) for line in f]


class RunThroughManifest(FakeBuild):
    def test_platform_is_stamped_from_manifest(self):
        self.assertEqual(self.run_main("--runs", "1"), 0)
        plat = self.records()[0]["platform"]
        self.assertEqual((plat["cc"], plat["liboqs_commit"], plat["secp_commit"], plat["prototype_commit"]),
                         ("fake cc 9", "a" * 40, "b" * 40, "c" * 40))
        self.assertEqual(plat["manifest_sha256"], m.sha256_file(self.manifest))
        self.assertIn("os_version", plat)
        self.assertEqual(set(plat["bench_sha256"]), {"strict", "native"})

    def test_scale_is_recorded(self):
        self.run_main("--runs", "1", "--scale", "3")
        self.assertEqual({r["scale"] for r in self.records()}, {3})

    def test_variant_order_alternates_and_is_recorded(self):
        self.run_main("--runs", "2")
        seen = {(r["run"], r["variant"]): r["order"] for r in self.records()}
        self.assertEqual(seen, {(1, "strict"): 0, (1, "native"): 1, (2, "native"): 0, (2, "strict"): 1})

    def test_tampered_binary_is_refused_before_running(self):
        with open(os.path.join(self.build, "bin", "pq_verify_bench_strict"), "a") as f:
            f.write("# swapped\n")
        with self.assertRaisesRegex(SystemExit, "sha256"):
            self.run_main("--runs", "1")
        self.assertFalse(os.path.exists(self.out))

    def test_missing_manifest_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "manifest"):
            self.run_main("--runs", "1", build=os.path.join(self.root, "nowhere"))

    def test_corrupt_manifest_is_refused(self):
        with open(self.manifest, "w") as f:
            f.write("{not json")
        with self.assertRaisesRegex(SystemExit, "manifest"):
            self.run_main("--runs", "1")

    def test_duplicate_scheme_output_is_refused(self):
        dup = GOOD + "Falcon-padded-512 verify_us 19.36 ratio_vs_schnorr 1.63 fair_weight 82 (ok=1)\n"
        self.install("native", dup)
        with self.assertRaisesRegex(SystemExit, "duplicate scheme"):
            self.run_main("--runs", "1")

    def test_version_mismatch_with_manifest_is_refused(self):
        self.install("strict", GOOD.replace("liboqs 0.16.0", "liboqs 0.15.0"))
        with self.assertRaisesRegex(SystemExit, "manifest says"):
            self.run_main("--runs", "1")

    def test_host_id_override_names_records_and_default_dir(self):
        host = "aarch64-apple-m5-max-orbstack-linux"
        env = {"BUILD_DIR": self.build}
        with mock.patch.dict(os.environ, env), mock.patch.object(bench_verify, "ROOT", self.root), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bench_verify.main(["bench_verify.py", "--runs", "1", "--host-id", host]), 0)
        with open(os.path.join(self.root, "results", host, "verify.jsonl")) as f:
            self.assertEqual({json.loads(line)["host_id"] for line in f}, {host})

    def test_host_id_override_must_be_a_slug(self):
        for bad in ("../escape", "Has-Upper", "a b", "", "-lead", "trail-"):
            with self.subTest(bad=bad), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as cm:
                bench_verify.parse_args(["bench_verify.py", "--host-id", bad])
            self.assertEqual(cm.exception.code, 2)

    def test_ok_zero_gives_exit_1(self):
        self.install("strict", GOOD.replace("fair_weight 82 (ok=1)", "fair_weight 82 (ok=0)"))
        self.assertEqual(self.run_main("--runs", "1"), 1)


if __name__ == "__main__":
    unittest.main()
