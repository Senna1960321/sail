"""Offline regressions for the CI performance reports."""
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name("report.py")
START = "ffi.mobile.start_ms"
FOOTPRINT = "ffi.mobile.idle_footprint_kb"
RSS = "ffi.mobile.idle_rss_kb"
SIZE = "size.cli.size_bytes"


class Reports(unittest.TestCase):
    def setUp(self):
        parts = tempfile.TemporaryDirectory()
        self.addCleanup(parts.cleanup)
        self.parts = Path(parts.name)

    def write(self, name, values):
        file = self.parts / (name + ".json")
        metrics = {
            key: {"median": statistics.median(rounds), "rounds": rounds}
            for key, rounds in values.items()
        }
        file.write_text(json.dumps({"schema": 1, "sha": "abcdef0", "metrics": metrics}))
        return file

    def report(self, *args, expected=0):
        run = subprocess.run([sys.executable, REPORT, *args], text=True, capture_output=True)
        self.assertEqual(run.returncode, expected, run.stderr or run.stdout)
        return run.stdout

    def test_dispatch_excludes_macos_even_when_it_finishes_first(self):
        self.write("perf-macos", {START: [190, 200], FOOTPRINT: [6000]})
        self.write("perf-measure-1", {START: [9, 10, 11], RSS: [8000]})
        self.write("perf-size-x86_64", {SIZE: [12345]})
        linux = json.loads(self.report("merge-linux", self.parts))["metrics"]
        self.assertEqual(linux[START], {"median": 10, "rounds": [9, 10, 11]})
        self.assertEqual(set(linux), {START, RSS, SIZE})

    def test_calibration_combines_measurements_without_sizes(self):
        self.write("perf-measure-2", {START: [13]})
        self.write("perf-measure-1", {START: [9]})
        linux = json.loads(self.report("merge-linux", self.parts))["metrics"]
        self.assertEqual(linux[START], {"median": 11, "rounds": [9, 13]})

    def test_macos_and_sizes_alone_are_not_a_linux_run(self):
        self.write("perf-macos", {START: [190], FOOTPRINT: [6000]})
        self.write("perf-size-x86_64", {SIZE: [12345]})
        self.report("merge-linux", self.parts, expected=1)

    def test_mixed_baseline_keeps_linux_memory_size_and_clean_comparisons(self):
        linux = self.write("perf-measure-1", {START: [10], RSS: [1000], SIZE: [100]})
        mac = self.write("perf-macos", {START: [190], FOOTPRINT: [6000]})
        mixed = self.parts / "legacy.json"
        mixed.write_text(self.report("merge", mac, linux))
        now = self.write("current", {START: [30], RSS: [1100], SIZE: [110]})
        table = self.report("compare", now, mixed, "--release", linux, expected=3)
        self.assertIn(f"| {START} | 30 | — | +200.0% |", table)
        self.assertIn(f"{RSS}: +10.0% against master", table)
        self.assertIn(f"{SIZE}: +10.0% against master", table)
        self.assertIn("macOS", table)
        self.assertIn(f"| {START} | 30 | **+200.0%** | — |",
                      self.report("compare", now, linux, "--release", mixed, expected=3))

    def test_retained_metrics_must_exceed_the_limit(self):
        mixed = self.write("legacy", {FOOTPRINT: [6000], RSS: [1000], SIZE: [10500]})
        release = self.write("release", {SIZE: [10200]})
        at_limit = self.write("current", {RSS: [1070], SIZE: [10710]})
        table = self.report("compare", at_limit, mixed, "--release", release)
        self.assertIn(f"| {RSS} | 1070 | +7.0% | — |", table)
        self.assertIn(f"| {SIZE} | 10710 | +2.0% | +5.0% |", table)

        over = self.write("larger", {RSS: [1071], SIZE: [10711]})
        warnings = self.report("compare", over, mixed, "--release", release, expected=3)
        self.assertIn(f"{RSS}: +7.1% against master", warnings)
        self.assertIn(f"{SIZE}: +2.0% against master", warnings)
        self.assertIn(f"{SIZE}: +5.0% against release", warnings)

    def test_standalone_macos_comparison_is_unchanged(self):
        mac = self.write("perf-macos", {START: [190], FOOTPRINT: [6000]})
        self.assertIn(f"| {START} | 190 | +0.0% |", self.report("compare", mac, mac))


if __name__ == "__main__":
    unittest.main()
