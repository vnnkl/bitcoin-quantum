#!/usr/bin/env python3
"""Summarise fuzz_run.sh run directories as a markdown table (one row per run).

    python3 scripts/fuzz_report.py build/fuzz/runs/*-long > results/<host_id>/fuzz_runs.md
"""
import os
import re
import sys

# libFuzzer fork-mode status line, e.g.
# "#123456: cov: 4321 ft: 12345 corp: 678 exec/s: 1234 oom/timeout/crash: 0/0/0 time: 3600s job: 12 dft_time: 0"
STATUS = re.compile(r"^#(\d+): cov: (\d+) ft: (\d+) corp: (\d+) exec/s: (\d+) oom/timeout/crash: (\d+)/(\d+)/(\d+) time: (\d+)s")


def parse_run_txt(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            k, _, v = line.rstrip("\n").partition(" ")
            out[k] = v
    return out


def last_status(log_path):
    last = None
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = STATUS.match(line)
            if m:
                last = m
    if last is None:
        return None
    keys = ("execs", "cov", "ft", "corp", "exec_s", "oom", "timeout", "crash", "time")
    return dict(zip(keys, (int(g) for g in last.groups())))


def load_range(path):
    if not os.path.exists(path):
        return None
    vals = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            nums = re.findall(r"\d+\.\d+", line)
            if nums:
                vals.append(float(nums[0]))  # 1-minute load average
    return (min(vals), max(vals)) if vals else None


def row(run_dir):
    meta = parse_run_txt(os.path.join(run_dir, "run.txt"))
    st = last_status(os.path.join(run_dir, "fuzz.log"))
    load = load_range(os.path.join(run_dir, "load.txt"))
    if st is None:
        raise SystemExit(f"{run_dir}: no libFuzzer status line in fuzz.log")
    wall = int(meta.get("wall_seconds", st["time"]))
    return (f"| {meta['target']} | {meta['label']} | {meta['fork_jobs']} | {wall} | {st['execs']:,} | "
            f"{st['execs'] // max(wall, 1):,} | {st['cov']} | {st['ft']} | {meta.get('corpus_files_start', '?')} → "
            f"{meta.get('corpus_files_end', '?')} | {st['crash']}/{st['timeout']}/{st['oom']} | "
            + (f"{load[0]:.1f}–{load[1]:.1f}" if load else "n/a") + " |")


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    print("| target | run | jobs | wall s | execs | execs/s | cov | ft | corpus files | crash/timeout/oom | load 1-min |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for d in argv[1:]:
        print(row(d))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
