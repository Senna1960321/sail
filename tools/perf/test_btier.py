"""Offline regressions for the Tier B summary reader."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name("btier.py")


class TierBPaths(unittest.TestCase):
    def test_rounds_and_server_rows_do_not_depend_on_parent_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ordinary"
            for i in (1, 2, 3):
                for side, speed in (("base", 100), ("new", 75)):
                    summary = root / "results" / side / f"r{i}/results/one/summary.json"
                    summary.parent.mkdir(parents=True)
                    record = {"scenario": "normal", "workload": "bulk", "result": {"mbps": speed}}
                    summary.write_text(json.dumps({"schema": 1, "runs": [
                        {"name": "cell", "records": [record]},
                    ]}))
            server = root / "results/server/results/one/summary.json"
            server.parent.mkdir(parents=True)
            server.write_text(json.dumps({"cell/server_kb_per_conn": {"ratio": 1}}))

            for directory in ("ordinary", "r7/run", "results[copy]"):
                with self.subTest(directory=directory):
                    dest = Path(tmp) / directory
                    dest.parent.mkdir(exist_ok=True)
                    if dest != root:
                        root.rename(dest)
                        root = dest
                    run = subprocess.run([sys.executable, REPORT, root], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 1, run.stderr or run.stdout)
                    self.assertIn("0.750–0.750", run.stdout)
                    self.assertIn("server/cell | server_kb_per_conn", run.stdout)
                    self.assertIn("1 past their limit", run.stdout)


if __name__ == "__main__":
    unittest.main()
