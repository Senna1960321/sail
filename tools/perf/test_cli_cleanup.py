"""Failure paths in the Tier A measurement runner, without a network load."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import cli


class Cleanup(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.helper = self.work / "helper"
        self.helper.write_text("#!/bin/sh\nexec sleep 60\n")
        self.helper.chmod(0o755)
        self.started = []
        spawn = subprocess.Popen

        def record(*args, **kwargs):
            proc = spawn(*args, **kwargs)
            self.started.append(proc)
            self.addCleanup(self.reap, proc)
            return proc

        for name, value in [("subprocess.Popen", record), ("SETTLE", 0),
                            ("wait_port", Mock()), ("free_ports", Mock(return_value=(1, 2)))]:
            patcher = patch("cli." + name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def reap(proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        if proc.stdout:
            proc.stdout.close()

    def test_sail_launch_failed(self):
        with self.assertRaises(FileNotFoundError):
            cli.measure(self.work / "missing", self.helper, "desktop", self.work)
        self.assertEqual(len(self.started), 1)
        self.assertIsNotNone(self.started[0].returncode)

    def test_rss_failed_while_load_held(self):
        with patch.object(cli, "rss_kb", side_effect=[100, RuntimeError("sample failed")]):
            with self.assertRaisesRegex(RuntimeError, "sample failed"):
                cli.measure(self.helper, self.helper, "desktop", self.work)
        self.assertEqual(len(self.started), 3)
        for proc in self.started:
            self.assertIsNotNone(proc.returncode)
        self.assertTrue(self.started[-1].stdout.closed)

    def test_completed_round(self):
        self.helper.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = concurrent ]; then echo '{}'; exit 0; fi\n"
            "exec sleep 60\n"
        )
        with patch.object(cli, "rss_kb", side_effect=[100, 200]), \
                patch.object(cli, "peak_rss_kb", return_value=240), \
                patch.object(cli, "counts", side_effect=[(1, 10), (2, 20), (3, 30)]), \
                patch.object(cli, "netgen"):
            row = cli.measure(self.helper, self.helper, "desktop", self.work)
        self.assertEqual(row["peak_rss_kb"], 240)
        self.assertEqual(row["held_kb_per_connection"], 100 / cli.held_for("desktop"))
        self.assertEqual(len(self.started), 3)
        for proc in self.started:
            self.assertIsNotNone(proc.returncode)

    def test_unresponsive_child_is_killed_and_reaped(self):
        child = Mock()
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired("helper", 10), -9]
        cli.stop(child)
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()
        self.assertEqual(child.wait.call_count, 2)


if __name__ == "__main__":
    unittest.main()
