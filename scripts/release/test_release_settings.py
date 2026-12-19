"""Exercise the release settings step without a GitHub run, tag or upload."""

import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"


class SettingsTest(unittest.TestCase):
    def settings(self, version, *, publish=True, prerelease=False):
        block = WORKFLOW.read_text().split("- name: release settings\n", 1)[1]
        script = block.split("run: |\n", 1)[1].split("\n      - name:", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs/releases").mkdir(parents=True)
            (root / "docs/releases" / f"{version}.md").write_text("Release notes\n")
            output = root / "output"
            env = dict(PATH=os.environ["PATH"], VERSION=version, APPLE="true",
                       PUBLISH=str(publish).lower(), PRERELEASE=str(prerelease).lower(),
                       GITHUB_OUTPUT=str(output))
            result = subprocess.run(["bash", "-e", "-c", textwrap.dedent(script)],
                                    cwd=root, env=env, capture_output=True, text=True)
            return result, output.read_text().strip() if output.is_file() else ""

    def test_publish_refuses_latest_for_previews(self):
        for version in ("0.25.0", "0.26.0-pre.1", "1.0.0-rc.2", "2.1.0-beta+build"):
            with self.subTest(version=version):
                result, flags = self.settings(version)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("prerelease=true", result.stdout)
                self.assertEqual(flags, "")

    def test_explicit_prereleases(self):
        for version in ("0.25.0", "0.26.0-pre.1", "1.0.0-rc.2", "1.0.0"):
            result, flags = self.settings(version, prerelease=True)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(flags, "flags=--prerelease --latest=false")

    def test_stable_versions_including_build_metadata(self):
        for version in ("1.0.0", "2.0.0+build-1"):
            result, flags = self.settings(version)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(flags, "flags=--latest")

    def test_dry_runs_still_work_with_default_inputs(self):
        result, _ = self.settings("0.26.0-pre.1", publish=False)
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
