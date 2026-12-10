"""Real Git controls for bounded transport recovery and immutable source identity."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from scripts import fetch_ci_musl
from scripts.fetch_ci_musl import acquire


class MuslFetchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original = self.root / "original"
        subprocess.run(["git", "init", "-q", str(self.original)], check=True)
        (self.original / "original.c").write_bytes(b"int original(void) { return 42; }\n")
        self.git("add", "original.c")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "Original fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.original), *args], stderr=subprocess.STDOUT)

    def fetch(self, sources, **kwargs):
        return acquire(self.root / "accepted", self.root / "evidence", sources=sources,
                       commit=self.commit, tree=kwargs.pop("tree", self.tree), **kwargs)

    def test_original_transport_succeeds_without_contacting_fallback(self):
        result = self.fetch(((str(self.original), 2), (str(self.root / "missing"), 1)))
        self.assertEqual(result["status"], "passed")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertEqual((self.root / "accepted/original.c").read_bytes(), (self.original / "original.c").read_bytes())
        self.assertFalse(result["source_lowering_qualified"])

    def test_failed_primary_attempts_are_retained_before_exact_mirror_success(self):
        result = self.fetch(((str(self.root / "missing"), 2), (str(self.original), 1)))
        self.assertEqual([a["status"] for a in result["attempts"]],
                         ["transport_failed", "transport_failed", "accepted"])
        for attempt in result["attempts"][:2]:
            self.assertTrue(Path(attempt["repository"]).is_dir())
        self.assertEqual(result["commit"], self.commit)
        self.assertEqual(result["tree"], self.tree)

    def test_wrong_tree_fails_without_hiding_identity_failure_with_fallback(self):
        with self.assertRaisesRegex(ValueError, "commit/tree differs"):
            self.fetch(((str(self.original), 2), (str(self.original), 1)), tree="0" * 40)
        result = json.loads((self.root / "evidence/result.json").read_text())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertFalse((self.root / "accepted").exists())

    def test_all_failed_transports_remain_failure_and_keep_logs(self):
        with self.assertRaisesRegex(ValueError, "all bounded"):
            self.fetch(((str(self.root / "missing"), 2),))
        result = json.loads((self.root / "evidence/result.json").read_text())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["attempts"]), 2)
        self.assertTrue(all(Path(c["log"]["path"]).is_file() for c in result["commands"]))
        self.assertFalse((self.root / "accepted").exists())

    def test_existing_destination_is_preserved(self):
        destination = self.root / "accepted"
        destination.mkdir()
        marker = destination / "keep"
        marker.write_text("unchanged")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.fetch(((str(self.original), 1),))
        self.assertEqual(marker.read_text(), "unchanged")

    def test_clean_checkout_conversion_cannot_change_original_blob_bytes(self):
        (self.original / '.gitattributes').write_text('original.c text eol=crlf\n')
        self.git('add', '.gitattributes')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Checkout conversion')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()
        self.tree = self.git('rev-parse', 'HEAD^{tree}').decode().strip()
        with self.assertRaisesRegex(ValueError, 'literal tracked source bytes'):
            self.fetch(((str(self.original), 1),))
        self.assertFalse((self.root / 'accepted').exists())

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_timeout_kills_term_ignoring_child_after_leader_exits_zero(self):
        real_git = shutil.which("git")
        ready = self.root / "descendant.json"
        survived = self.root / "descendant-survived"
        child = (
            "import json, os, signal, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"Path({str(ready)!r}).write_text(json.dumps({{'pid': os.getpid(), 'pgid': os.getpgrp()}}))\n"
            "time.sleep(2)\n"
            f"Path({str(survived)!r}).write_text('survived timeout')\n"
            "time.sleep(30)\n"
        )
        wrapper = self.root / "timeout-git"
        wrapper.write_text(
            f"#!{sys.executable}\n"
            "import os, signal, subprocess, sys, time\n"
            "args = sys.argv[1:]\n"
            "if 'fetch' in args:\n"
            " signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            f" subprocess.Popen([sys.executable, '-c', {child!r}])\n"
            " time.sleep(30)\n"
            "else:\n"
            f" os.execv({real_git!r}, ['git', *args])\n"
        )
        wrapper.chmod(0o755)
        try:
            with mock.patch.object(fetch_ci_musl.shutil, "which", return_value=str(wrapper)):
                with self.assertRaisesRegex(ValueError, "all bounded"):
                    self.fetch(((str(self.original), 1),), timeout=1)
            self.assertTrue(ready.is_file(), "descendant must start before the timeout")
            result = json.loads((self.root / "evidence/result.json").read_text())
            fetch = result["commands"][result["attempts"][0]["fetch_command"]]
            self.assertTrue(fetch["timed_out"])
            self.assertEqual(fetch["exit_code"], 0, "leader deliberately exits zero on TERM")
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["attempts"][0]["status"], "transport_failed")
            self.assertTrue(Path(fetch["log"]["path"]).is_file())
            self.assertFalse((self.root / "accepted").exists())
            # A broken cleanup that waits only for the leader leaves its child
            # alive long enough to write this marker after the timed-out fetch.
            time.sleep(1.2)
            self.assertFalse(survived.exists(), "TERM-ignoring descendant survived cleanup")
        finally:
            if ready.is_file():
                group = json.loads(ready.read_text())["pgid"]
                try:
                    os.killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass


if __name__ == "__main__":
    unittest.main()
