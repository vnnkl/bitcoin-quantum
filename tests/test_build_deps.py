import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "scripts", "build_deps.sh")
GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}


def call(fn, *args, vendor, build):
    """Run one function of build_deps.sh (sourced, main not run); return the CompletedProcess."""
    env = {**GIT_ENV, "VENDOR_DIR": vendor, "BUILD_DIR": build}
    return subprocess.run(["bash", "-c", f'source "{SCRIPT}"; mkdir -p "$BUILD_DIR"; "$@"', "bash", fn, *args],
                          capture_output=True, text=True, env=env)


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=GIT_ENV).stdout.strip()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vendor = os.path.join(self.tmp.name, "vendor")
        self.build = os.path.join(self.tmp.name, "build")

    def path(self, *parts):
        return os.path.join(self.tmp.name, *parts)

    def make_upstream(self):
        repo = self.path("upstream")
        os.makedirs(repo)
        git("init", "-q", cwd=repo)
        with open(os.path.join(repo, "f"), "w") as f:
            f.write("x")
        git("add", "f", cwd=repo)
        git("commit", "-qm", "c", cwd=repo)
        return repo, git("rev-parse", "HEAD", cwd=repo)


class StagedFetch(Fixture):
    def test_failed_fetch_leaves_no_checkout_and_next_run_recovers(self):
        repo, commit = self.make_upstream()
        bad = call("fetch_pinned", "dep", self.path("missing"), commit, vendor=self.vendor, build=self.build)
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.vendor, "dep")))
        good = call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(git("rev-parse", "HEAD", cwd=os.path.join(self.vendor, "dep")), commit)

    def test_wrong_commit_is_rejected_and_not_published(self):
        repo, commit = self.make_upstream()
        res = call("fetch_pinned", "dep", "file://" + repo, "0" * 40, vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.vendor, "dep")))

    def test_reuse_requires_pinned_commit(self):
        repo, commit = self.make_upstream()
        call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        res = call("fetch_pinned", "dep", "file://" + repo, "1" * 40, vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("expected", res.stderr)


class DirtySource(Fixture):
    def test_dirty_checkout_is_refused(self):
        repo, commit = self.make_upstream()
        call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        with open(os.path.join(self.vendor, "dep", "f"), "w") as f:
            f.write("tampered")
        res = call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("local changes", res.stderr)

    def test_untracked_file_is_refused(self):
        repo, commit = self.make_upstream()
        call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        with open(os.path.join(self.vendor, "dep", "new"), "w") as f:
            f.write("x")
        res = call("fetch_pinned", "dep", "file://" + repo, commit, vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)


class StrictFlags(Fixture):
    def test_strict_turns_off_every_extension_and_arch_variant(self):
        res = subprocess.run(["bash", "-c", f'source "{SCRIPT}"; printf "%s\\n" "${{OQS_STRICT[@]}}"'],
                             capture_output=True, text=True)
        flags = res.stdout.split()
        for name in ("OQS_USE_AES_INSTRUCTIONS", "OQS_USE_AVX512BW_INSTRUCTIONS", "OQS_USE_AVX512DQ_INSTRUCTIONS",
                     "OQS_USE_AVX512F_INSTRUCTIONS", "OQS_ENABLE_SIG_ml_dsa_44_aarch64",
                     "OQS_ENABLE_SIG_falcon_padded_512_aarch64"):
            self.assertIn(f"-D{name}=OFF", flags)

    def test_liboqs_installs_into_lib(self):
        res = subprocess.run(["bash", "-c", f'source "{SCRIPT}"; printf "%s\\n" "${{OQS_COMMON[@]}}"'],
                             capture_output=True, text=True)
        self.assertIn("-DCMAKE_INSTALL_LIBDIR=lib", res.stdout.split())


class StrictHeader(Fixture):
    def header(self, text=None):
        path = self.path("oqsconfig.h")
        if text is not None:
            with open(path, "w") as f:
                f.write(text)
        return path

    def test_missing_header_is_a_failure(self):
        res = call("check_strict_header", self.header(), vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cannot read", res.stderr)

    def test_enabled_extension_is_a_failure(self):
        res = call("check_strict_header", self.header("#define OQS_USE_ARM_NEON_INSTRUCTIONS 1\n"),
                   vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("OQS_USE_ARM_NEON", res.stderr)

    def assert_rejected(self, line):
        res = call("check_strict_header", self.header(line + "\n"), vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0, line)

    def test_every_forbidden_define_family_is_rejected(self):
        for name in ("OQS_USE_AES_INSTRUCTIONS", "OQS_USE_AVX512F_INSTRUCTIONS", "OQS_USE_ARM_SHA3_INSTRUCTIONS",
                     "OQS_ENABLE_SHA3_xkcp_low_avx2", "OQS_ENABLE_SIG_ml_dsa_44_aarch64",
                     "OQS_ENABLE_SIG_falcon_padded_512_avx2", "OQS_ENABLE_SIG_ml_dsa_44_x86_64",
                     "OQS_DIST_BUILD", "OQS_DIST_ARM64_V8_BUILD", "OQS_USE_OPENSSL", "OQS_USE_AES_OPENSSL"):
            self.assert_rejected(f"#define {name} 1")

    def test_defines_with_loose_whitespace_are_rejected(self):
        self.assert_rejected("#  define   OQS_USE_AVX2_INSTRUCTIONS   1")

    def test_unrelated_defines_pass(self):
        text = "#define OQS_USE_PTHREADS 1\n#define OQS_USE_CUPQC 0\n#define OQS_ENABLE_SIG_ml_dsa_44 1\n" \
               "/* #undef OQS_USE_AVX2_INSTRUCTIONS */\n"
        res = call("check_strict_header", self.header(text), vendor=self.vendor, build=self.build)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_x86_64_baseline_sse_passes(self):
        # liboqs defines these on every x86_64 build; in 0.16.0 they change no compiled code.
        text = "#define OQS_USE_SSE_INSTRUCTIONS 1\n#define OQS_USE_SSE2_INSTRUCTIONS 1\n"
        res = call("check_strict_header", self.header(text), vendor=self.vendor, build=self.build)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_sse_beyond_the_x86_64_baseline_is_rejected(self):
        for name in ("OQS_USE_SSE3_INSTRUCTIONS", "OQS_USE_POPCNT_INSTRUCTIONS", "OQS_USE_BMI2_INSTRUCTIONS"):
            self.assert_rejected(f"#define {name} 1")

    def test_clean_header_passes(self):
        res = call("check_strict_header", self.header('#define OQS_VERSION_TEXT "0.16.0"\n'),
                   vendor=self.vendor, build=self.build)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_version_is_read_from_header(self):
        res = call("oqs_version", self.header('#define OQS_VERSION_TEXT "0.16.0"\n'), vendor=self.vendor, build=self.build)
        self.assertEqual(res.stdout, "0.16.0")

    def test_header_without_version_is_a_failure(self):
        res = call("oqs_version", self.header("// nothing\n"), vendor=self.vendor, build=self.build)
        self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
