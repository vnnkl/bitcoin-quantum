#!/usr/bin/env python3
"""Regenerate contrib/slh-ground-sigs/ from the committed grinding results.

Re-signs every row of A_labels.csv (key seed, message, R) with build/slh/slhx eval,
checks the compression count, and writes sigs.bin (pk || msg || sig records),
sigs.csv (one manifest row per record) and sigs.bin.sha256.

    scripts/build_slh_tools.sh && python3 scripts/slh_ground_kit.py
"""
import argparse
import csv
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / "contrib" / "slh-ground-sigs"
LABELS = ROOT / "results" / "arm64-apple-m5-max-darwin" / "slh" / "A_labels.csv"
SLHX = ROOT / "build" / "slh" / "slhx"
PK_SZ, MSG_SZ, SIG_SZ, R_SZ = 32, 32, 7856, 16
REC_SZ = PK_SZ + MSG_SZ + SIG_SZ
FIELDS = ["id", "label", "key", "pk", "msg", "R", "compressions", "sha256"]


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def split_records(data):
    if len(data) % REC_SZ:
        raise ValueError(f"{len(data)} bytes is not a multiple of the {REC_SZ}-byte record")
    return [data[i:i + REC_SZ] for i in range(0, len(data), REC_SZ)]


def manifest(labels, records):
    """One row per record; each record must be the signature its label row describes."""
    if len(labels) != len(records):
        raise ValueError(f"{len(labels)} labels but {len(records)} records")
    rows = []
    for i, (lab, rec) in enumerate(zip(labels, records)):
        msg = rec[PK_SZ:PK_SZ + MSG_SZ].hex()
        r = rec[PK_SZ + MSG_SZ:PK_SZ + MSG_SZ + R_SZ].hex()
        if msg != lab["msg"]:
            raise ValueError(f"record {i}: msg {msg} != label msg {lab['msg']}")
        if r != lab["R"]:
            raise ValueError(f"record {i}: R {r} != label R {lab['R']}")
        rows.append({"id": i, "label": lab["label"], "key": lab["key"], "pk": rec[:PK_SZ].hex(),
                     "msg": msg, "R": r, "compressions": lab["compressions"],
                     "sha256": hashlib.sha256(rec).hexdigest()})
    return rows


def write_kit(kit_dir, rows, records):
    data = b"".join(records)
    (kit_dir / "sigs.bin").write_bytes(data)
    with open(kit_dir / "sigs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    (kit_dir / "sigs.bin.sha256").write_text(f"{hashlib.sha256(data).hexdigest()}  sigs.bin\n")


def sign(slhx, lab):
    """Re-create one record with slhx eval; its compression count must match the label's."""
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "rec.bin"
        p = subprocess.run([str(slhx), "eval", lab["key"], lab["msg"], lab["R"], str(out)],
                           capture_output=True, text=True)
        if p.returncode != 0:
            sys.exit(f"slhx eval failed for {lab['label']} ({p.returncode}): {p.stderr.strip()}")
        [res] = list(csv.DictReader(p.stdout.splitlines()))
        if res["ok"] != "1" or res["compressions"] != lab["compressions"]:
            sys.exit(f"{lab['label']}: slhx gives ok={res['ok']} compressions={res['compressions']}, "
                     f"label says {lab['compressions']}")
        return out.read_bytes()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", type=Path, default=LABELS)
    ap.add_argument("--slhx", type=Path, default=SLHX)
    ap.add_argument("--out", type=Path, default=KIT)
    a = ap.parse_args()
    if not a.slhx.is_file():
        sys.exit(f"{a.slhx} not found; run scripts/build_slh_tools.sh first")
    labels = read_csv(a.labels)
    records = [sign(a.slhx, lab) for lab in labels]
    rows = manifest(labels, records)
    a.out.mkdir(parents=True, exist_ok=True)
    write_kit(a.out, rows, records)
    print((a.out / "sigs.bin.sha256").read_text(), end="")


if __name__ == "__main__":
    main()
