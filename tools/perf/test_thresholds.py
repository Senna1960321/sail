"""Tier A alerts only when growth exceeds the documented maximum."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name("report.py")


class Limits(unittest.TestCase):
    def compare(self, metric, before, now, *, against_release=False):
        with tempfile.TemporaryDirectory() as tmp:
            def report(name, value):
                path = Path(tmp) / name
                path.write_text(json.dumps({
                    "schema": 1, "sha": "abc1234",
                    "metrics": {metric: {"median": value, "rounds": [value]}},
                }))
                return path

            new, old = report("new", now), report("old", before)
            # Isolate the release limit by comparing new to itself for master.
            bases = [new, "--release", old] if against_release else [old]
            return subprocess.run([sys.executable, REPORT, "compare", new, *bases],
                                  capture_output=True, text=True)

    def test_exact_limits_are_allowed(self):
        for metric, before, now, release in [
            ("size.cli.size_bytes", 100, 102, False),
            ("size.cli.size_bytes", 100, 105, True),
            ("cli.desktop.idle_rss_kb", 1000, 1070, False),
            ("ffi.mobile.footprint_kb_per_connection", 1.1, 1.21, True),
        ]:
            with self.subTest(metric=metric, release=release):
                result = self.compare(metric, before, now, against_release=release)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("Over the limit", result.stdout)

    def test_crossings_even_when_display_rounds_to_the_limit(self):
        for now, release in [(102001, False), (105001, True)]:
            with self.subTest(release=release):
                result = self.compare("size.cli.size_bytes", 100000, now, against_release=release)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn("against " + ("release" if release else "master"), result.stdout)


if __name__ == "__main__":
    unittest.main()
