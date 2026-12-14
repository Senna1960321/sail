"""Non-finite numbers must not enter published reports or comparisons."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name("report.py")


class FiniteValues(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sample = Path(tmp.name) / "sample.log"
        self.report = Path(tmp.name) / "report.json"

    def run_report(self, *args, code=1):
        result = subprocess.run([sys.executable, REPORT, *args], text=True, capture_output=True)
        self.assertEqual(result.returncode, code, result.stdout or result.stderr)
        if code:
            self.assertIn("non-finite", result.stderr)
        return result.stdout

    def test_collect_rejects_nonfinite_tokens_and_overflow(self):
        for number in ("NaN", "Infinity", "-Infinity", "1e309"):
            with self.subTest(number=number):
                self.sample.write_text('PERF {"idle_rss_kb":' + number + '}\n')
                self.run_report("collect", "--sha", "abcdef0", self.sample)

    def test_median_overflow_does_not_write_infinity(self):
        self.sample.write_text('PERF {"idle_rss_kb": 1e308}\n' * 2)
        self.run_report("collect", "--sha", "abcdef0", self.sample)

    def test_existing_report_with_a_bad_round_fails_even_with_a_finite_median(self):
        self.sample.write_text('PERF {"idle_rss_kb": 128.5}\n')
        good = self.run_report("collect", "--sha", "abcdef0", self.sample, code=0)
        self.report.write_text(good)
        self.run_report("check", self.report, code=0)
        data = json.loads(good)
        data["metrics"]["ffi.mobile.idle_rss_kb"]["rounds"].append(float("nan"))
        bad = self.report.with_name("bad.json")
        bad.write_text(json.dumps(data))
        for args in [("check", bad), ("merge", self.report, bad), ("compare", self.report, bad)]:
            with self.subTest(command=args[0]):
                self.run_report(*args)


if __name__ == "__main__":
    unittest.main()
