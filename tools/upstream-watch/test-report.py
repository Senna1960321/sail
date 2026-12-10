#!/usr/bin/env python3
"""Exercise branch lookups with local Git repositories and no network access."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class UpstreamReportTest(unittest.TestCase):
    def test_unreachable_fork_and_missing_branch_are_reported_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            script = work / "report.py"
            shutil.copyfile(Path(__file__).with_name("report.py"), script)
            forks = [
                {"fork": name, "branch": "sail", "upstream": "upstream",
                 "upstream_ref": "main", "owner": "test"}
                for name in ("unreachable", "reachable")
            ]
            (work / "forks.json").write_text(json.dumps(forks))
            subprocess.run(["git", "init", "-q", "--bare", str(work / "reachable.git")],
                           check=True)
            env = dict(os.environ, GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="1",
                       GIT_CONFIG_KEY_0=f"url.{work.as_uri()}/.insteadOf",
                       GIT_CONFIG_VALUE_0="https://github.com/")
            result = subprocess.run(
                [sys.executable, str(script), "--repo", str(work)],
                env=env, capture_output=True, text=True, check=True,
            )
            self.assertIn("**1** of 2 fork(s) need attention.", result.stdout)
            self.assertIn("### unreachable\n\nCould not be checked:", result.stdout)
            self.assertEqual(result.stdout.count("No `sail` branch yet."), 1)


if __name__ == "__main__":
    unittest.main()
