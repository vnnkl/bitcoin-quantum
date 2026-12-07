"""The repository must stay publishable as-is: no local home paths or hostname, no
personal email addresses, no stray build or scratch files, no oversized blobs."""
import os
import re
import socket
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import slh_grind  # noqa: E402

HOME_PATH = re.compile(r"(/Users/|/home/)[A-Za-z0-9._-]+/")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
ALLOWED_EMAIL = re.compile(r"@users\.noreply\.github\.com$")
STRAY = re.compile(r"(^|/)(__pycache__|\.DS_Store|todo\.md|build|vendor)(/|$)|\.(pyc|o|a|dylib|so)$")
MAX_BYTES = 10 * 1024 * 1024


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def text_of(rel):
    data = (ROOT / rel).read_bytes()
    return None if b"\0" in data[:8192] else data.decode("utf-8", errors="replace")


@unittest.skipUnless((ROOT / ".git").exists(), "needs a git checkout")
class TrackedFilesArePublishable(unittest.TestCase):
    def test_no_local_home_paths(self):
        hits = [f for f in tracked_files() if (t := text_of(f)) and HOME_PATH.search(t)]
        self.assertEqual(hits, [], "absolute home paths; write repo-relative paths instead")

    def test_no_local_hostname(self):
        name = socket.gethostname().split(".")[0]
        if len(name) < 4 or name.lower() == "localhost":
            self.skipTest("hostname too generic to search for")
        hits = [f for f in tracked_files() if (t := text_of(f)) and name.lower() in t.lower()]
        self.assertEqual(hits, [])

    def test_no_personal_email_addresses(self):
        hits = sorted({f"{f}: {m.group(0)}" for f in tracked_files() if (t := text_of(f))
                       for m in EMAIL.finditer(t) if not ALLOWED_EMAIL.search(m.group(0))})
        self.assertEqual(hits, [])

    def test_no_stray_files(self):
        self.assertEqual([f for f in tracked_files() if STRAY.search(f)], [])

    def test_no_oversized_files(self):
        self.assertEqual([f for f in tracked_files() if (ROOT / f).stat().st_size > MAX_BYTES], [])


class RecordedPathsAreRepoRelative(unittest.TestCase):
    def test_path_inside_repo_becomes_relative(self):
        self.assertEqual(slh_grind.repo_path(slh_grind.ROOT / "build" / "slh" / "corpus.bin"),
                         "build/slh/corpus.bin")

    def test_relative_path_is_kept(self):
        self.assertEqual(slh_grind.repo_path(Path("build/slh/A_sel.bin")), "build/slh/A_sel.bin")

    def test_path_outside_repo_keeps_only_its_name(self):
        self.assertEqual(slh_grind.repo_path(Path(os.sep, "elsewhere", "x", "corpus.bin")), "corpus.bin")


if __name__ == "__main__":
    unittest.main()
