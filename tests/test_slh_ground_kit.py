"""contrib/slh-ground-sigs: the committed records match the committed grinding CSVs,
and run.sh rejects bad arguments before building anything."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import slh_ground_kit as kit  # noqa: E402

RECORDS_SHA256 = "ffcc56116b8d589564044b57af4f645e7139ad1b64319f55405b415446da0e03"
LABEL = {"label": "x", "key": "7", "msg": "11" * 32, "R": "22" * 16, "compressions": "2199"}


def record(pk=b"\x01" * 32, msg=b"\x11" * 32, r=b"\x22" * 16):
    return pk + msg + r + b"\x33" * (kit.SIG_SZ - len(r))


class Manifest(unittest.TestCase):
    def test_row_carries_seeds_and_record_hash(self):
        rec = record()
        [row] = kit.manifest([LABEL], [rec])
        self.assertEqual(row, {"id": 0, "label": "x", "key": "7", "pk": "01" * 32, "msg": "11" * 32,
                               "R": "22" * 16, "compressions": "2199",
                               "sha256": hashlib.sha256(rec).hexdigest()})

    def test_rejects_record_signed_with_other_r(self):
        with self.assertRaisesRegex(ValueError, "R"):
            kit.manifest([LABEL], [record(r=b"\x23" * 16)])

    def test_rejects_record_for_other_message(self):
        with self.assertRaisesRegex(ValueError, "msg"):
            kit.manifest([LABEL], [record(msg=b"\x12" * 32)])

    def test_rejects_count_mismatch(self):
        with self.assertRaisesRegex(ValueError, "2 records"):
            kit.manifest([LABEL], [record(), record()])

    def test_split_rejects_partial_record(self):
        with self.assertRaisesRegex(ValueError, "multiple"):
            kit.split_records(record() + b"\0")

    def test_write_kit_round_trips(self):
        recs = [record(), record(pk=b"\x02" * 32)]
        rows = kit.manifest([LABEL, LABEL], recs)
        with tempfile.TemporaryDirectory() as d:
            kit.write_kit(Path(d), rows, recs)
            data = (Path(d) / "sigs.bin").read_bytes()
            self.assertEqual(kit.split_records(data), recs)
            self.assertEqual(kit.read_csv(Path(d) / "sigs.csv"),
                             [{k: str(v) for k, v in r.items()} for r in rows])
            self.assertEqual((Path(d) / "sigs.bin.sha256").read_text(),
                             f"{hashlib.sha256(data).hexdigest()}  sigs.bin\n")


class CommittedKit(unittest.TestCase):
    def test_records_are_the_selected_signatures(self):
        data = (kit.KIT / "sigs.bin").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), RECORDS_SHA256)
        self.assertEqual((kit.KIT / "sigs.bin.sha256").read_text(), f"{RECORDS_SHA256}  sigs.bin\n")

    def test_manifest_matches_labels_and_records(self):
        recs = kit.split_records((kit.KIT / "sigs.bin").read_bytes())
        expected = kit.manifest(kit.read_csv(kit.LABELS), recs)
        self.assertEqual(kit.read_csv(kit.KIT / "sigs.csv"),
                         [{k: str(v) for k, v in r.items()} for r in expected])

    def test_timer_is_the_repo_timer(self):
        self.assertEqual((kit.KIT / "slh_time.c").read_bytes(),
                         (ROOT / "tools" / "slh" / "slh_time.c").read_bytes())


SIGS_CSV = ("id,label,key,pk,msg,R,compressions,sha256\n"
            "0,typical,1,aa,bb,cc,2199,dd\n"
            "1,ground_L2,2,aa,bb,cc,2634,dd\n")


def round_csv(rows):
    """rows: (id, ok, slh_min, slh_med, schnorr_min, schnorr_med), in slh_time's CSV layout."""
    head = "id,ok,slh_min_us,slh_med_us,schnorr_min_us,schnorr_med_us,k,liboqs\n"
    return head + "".join(f"{i},{ok},{a},{b},{c},{d},11,0.16.0\n" for i, ok, a, b, c, d in rows)


class TableAwk(unittest.TestCase):
    """table.awk turns per-round timer CSVs into table.txt; ci_bench.sh reads columns 3 and 6."""

    def table(self, rounds):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "sigs.csv").write_text(SIGS_CSV)
            paths = []
            for n, rows in enumerate(rounds, 1):
                (Path(d) / f"round{n}.csv").write_text(round_csv(rows))
                paths.append(str(Path(d) / f"round{n}.csv"))
            return subprocess.run(["awk", "-F,", "-v", "weight=1100", "-f", str(kit.KIT / "table.awk"),
                                   str(Path(d) / "sigs.csv"), *paths], capture_output=True, text=True)

    def row(self, out, label):
        return next(line.split() for line in out.splitlines() if line.split()[1:2] == [label])

    def test_fair_weight_is_the_ratio_of_medians(self):
        # min ratio 50 * 400 / 10 = 2000; median ratio 50 * 500 / 20 = 1250
        rounds = [[(0, 1, 400, 500, 10, 20), (1, 1, 400, 500, 10, 20)]] * 3
        p = self.table(rounds)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        row = self.row(p.stdout, "ground_L2")
        self.assertEqual(row[3:6], ["500.00", "20.0000", "1250.0"])

    def test_median_over_rounds_and_range(self):
        rounds = [[(0, 1, 1, 400, 1, 20), (1, 1, 1, 400, 1, 20)],
                  [(0, 1, 1, 500, 1, 20), (1, 1, 1, 500, 1, 20)],
                  [(0, 1, 1, 600, 1, 20), (1, 1, 1, 600, 1, 20)]]
        row = self.row(self.table(rounds).stdout, "typical")
        self.assertEqual(row[5:7], ["1250.0", "[1000.0..1500.0]"])

    def test_sha_units_columns_stay_where_ci_bench_reads_them(self):
        rounds = [[(0, 1, 1, 500, 1, 20), (1, 1, 1, 527, 1, 20)]]
        row = self.row(self.table(rounds).stdout, "ground_L2")
        self.assertEqual((row[2], row[5]), ("2634", "1317.5"))

    def test_failed_verify_fails_the_table(self):
        rounds = [[(0, 1, 1, 500, 1, 20), (1, 0, 1, 500, 1, 20)]]
        p = self.table(rounds)
        self.assertEqual(p.returncode, 1)
        self.assertIn("FAIL", p.stdout)


class RunShArguments(unittest.TestCase):
    def run_sh(self, *args):
        return subprocess.run(["sh", str(kit.KIT / "run.sh"), *args], capture_output=True, text=True)

    def test_usage_without_arguments(self):
        p = self.run_sh()
        self.assertEqual(p.returncode, 64)
        self.assertIn("usage", p.stderr)

    def test_missing_liboqs_prefix_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.run_sh(str(Path(d) / "nope"), d)
        self.assertEqual(p.returncode, 66)
        self.assertIn("liboqs", p.stderr)

    def test_secp_dir_without_library_is_explained(self):
        with tempfile.TemporaryDirectory() as d:
            oqs = Path(d) / "oqs"
            (oqs / "include" / "oqs").mkdir(parents=True)
            (oqs / "include" / "oqs" / "oqs.h").touch()
            (oqs / "lib").mkdir()
            (oqs / "lib" / "liboqs.a").touch()
            p = self.run_sh(str(oqs), d)
        self.assertEqual(p.returncode, 66)
        self.assertIn("libsecp256k1", p.stderr)


if __name__ == "__main__":
    unittest.main()
