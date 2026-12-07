import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import manifest as m  # noqa: E402


class ManifestFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.manifest = os.path.join(self.dir, "manifest.json")
        self.art = "bin/tool"
        os.makedirs(os.path.join(self.dir, "bin"))
        self.write_artifact(b"v1")

    def write_artifact(self, data):
        with open(os.path.join(self.dir, self.art), "wb") as f:
            f.write(data)
        os.chmod(os.path.join(self.dir, self.art), 0o755)

    def full(self):
        return {"schema": 1, "compiler": "cc 1", "liboqs_version": "0.16.0",
                "sources": {n: {"url": "u", "commit": "c", "clean": True} for n in m.REQUIRED_SOURCES},
                "artifacts": {}}


class EffectiveFlags(ManifestFixture):
    CACHE = ("// comment\nSECP256K1_ENABLE_MODULE_ECDH:BOOL=OFF\nSECP256K1_ENABLE_MODULE_MUSIG:BOOL=ON\n"
             "CMAKE_C_VISIBILITY_PRESET:STRING=hidden\nCMAKE_INSTALL_LIBDIR:PATH=lib\nCMAKE_CXX_FLAGS:STRING=-x\n")

    def cache(self, text):
        path = os.path.join(self.dir, "CMakeCache.txt")
        with open(path, "w") as f:
            f.write(text)
        return path

    def test_only_relevant_settings_are_read(self):
        self.assertEqual(m.effective_flags(self.cache(self.CACHE)), {
            "SECP256K1_ENABLE_MODULE_ECDH": "OFF", "SECP256K1_ENABLE_MODULE_MUSIG": "ON",
            "CMAKE_C_VISIBILITY_PRESET": "hidden", "CMAKE_INSTALL_LIBDIR": "lib"})

    def test_command_stores_flags_in_manifest(self):
        self.assertEqual(m.main(["m", "secp-flags", self.manifest, self.cache(self.CACHE)]), 0)
        self.assertEqual(m.read_raw(self.manifest)["secp_flags"]["SECP256K1_ENABLE_MODULE_ECDH"], "OFF")

    def test_missing_or_irrelevant_cache_is_an_error(self):
        with self.assertRaises(m.ManifestError):
            m.effective_flags(os.path.join(self.dir, "nope"))
        with self.assertRaises(m.ManifestError):
            m.effective_flags(self.cache("CMAKE_CXX_FLAGS:STRING=-x\n"))


class Freshness(ManifestFixture):
    def test_matching_inputs_and_hash_are_fresh(self):
        m.record(self.manifest, "k", self.art, ["a=1"])
        self.assertTrue(m.is_fresh(self.manifest, "k", self.art, ["a=1"]))

    def test_changed_inputs_force_rebuild(self):
        m.record(self.manifest, "k", self.art, ["flag=-O2"])
        self.assertFalse(m.is_fresh(self.manifest, "k", self.art, ["flag=-O3"]))

    def test_modified_artifact_forces_rebuild(self):
        m.record(self.manifest, "k", self.art, ["a=1"])
        self.write_artifact(b"tampered")
        self.assertFalse(m.is_fresh(self.manifest, "k", self.art, ["a=1"]))

    def test_missing_or_corrupt_manifest_is_not_fresh(self):
        self.assertFalse(m.is_fresh(self.manifest, "k", self.art, []))
        with open(self.manifest, "w") as f:
            f.write("{not json")
        self.assertFalse(m.is_fresh(self.manifest, "k", self.art, []))


class VerifyBinaries(ManifestFixture):
    def make(self):
        data = self.full()
        m.record(self.manifest, "bench-strict", self.art, [])
        data["artifacts"] = m.read_raw(self.manifest)["artifacts"]
        return data

    def test_matching_hash_returns_path(self):
        paths = m.verify_binaries(self.make(), self.dir, ["strict"])
        self.assertEqual(paths["strict"], os.path.join(self.dir, self.art))

    def test_swapped_binary_is_rejected(self):
        data = self.make()
        self.write_artifact(b"other build")
        with self.assertRaisesRegex(m.ManifestError, "sha256"):
            m.verify_binaries(data, self.dir, ["strict"])

    def test_unrecorded_variant_is_rejected(self):
        with self.assertRaises(m.ManifestError):
            m.verify_binaries(self.make(), self.dir, ["native"])


class Load(ManifestFixture):
    def test_dirty_source_is_rejected(self):
        import json
        data = self.full()
        data["sources"]["liboqs"]["clean"] = False
        with open(self.manifest, "w") as f:
            json.dump(data, f)
        with self.assertRaisesRegex(m.ManifestError, "not clean"):
            m.load(self.manifest)

    def test_complete_manifest_loads(self):
        import json
        with open(self.manifest, "w") as f:
            json.dump(self.full(), f)
        self.assertEqual(m.load(self.manifest)["compiler"], "cc 1")


if __name__ == "__main__":
    unittest.main()
