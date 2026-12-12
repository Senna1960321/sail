"""Run the release manifest generator on two local sets of artifacts."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ManifestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def build(self, version, files, previous=None):
        dist = self.root / version
        dist.mkdir()
        for name, size in files.items():
            (dist / name).write_bytes(b"x" * size)
        first = next(iter(files))
        (dist / "ids.txt").write_text(f"{first} build-id\n")
        args = [sys.executable, str(Path(__file__).with_name("manifest.py")), str(dist), version]
        if previous:
            args.append(str(self.root / previous / "manifest.json"))
        notes = subprocess.check_output(args, text=True)
        return json.loads((dist / "manifest.json").read_text()), notes

    def test_release_files_keep_their_target_and_variant(self):
        target = "aarch64-unknown-linux-musl"
        sizes = {f"-{target}.tar.gz": 100, f"-{target}-router.tar.gz": 50,
                 "-x86_64-pc-windows-gnu.zip": 70, ".aar": 80,
                 "-symbols.tar.gz": 90, "-sbom.cdx.json": 120}
        previous = {f"sail-0.24.0{suffix}": n for suffix, n in sizes.items()}
        previous["SailC.xcframework.zip"] = 110
        first, notes = self.build("0.24.0", previous)
        self.assertFalse(notes)
        self.assertTrue(all("last_bytes" not in f for f in first["files"]))
        current = {name.replace("0.24.0", "1.0.0-rc.1"): n for name, n in previous.items()}
        archive = next(iter(current))
        current[archive] = 108
        current["sail-1.0.0-rc.1-new.tar.gz"] = 200
        data, notes = self.build("1.0.0-rc.1", current, "0.24.0")
        entries = {f["name"]: f for f in data["files"]}
        for name, n in previous.items():
            self.assertEqual(entries[name.replace("0.24.0", "1.0.0-rc.1")].get("last_bytes"), n)
        self.assertNotIn("last_bytes", entries["sail-1.0.0-rc.1-new.tar.gz"])
        self.assertEqual(data["grown"], [f"{archive}: 100 -> 108 bytes (+8.0%)"])
        self.assertIn(data["grown"][0], notes)
        self.assertEqual(entries[archive]["id"], "build-id")
        digest = hashlib.sha256(b"x" * 108).hexdigest()
        self.assertIn(f"{digest}  {archive}\n", (self.root / "1.0.0-rc.1/SHA256SUMS").read_text())

    def test_exactly_five_percent_is_not_above_threshold(self):
        self.build("1.0.0-rc.1", {"SailC.xcframework.zip": 100})
        data, notes = self.build("1.0.0", {"SailC.xcframework.zip": 105}, "1.0.0-rc.1")
        self.assertEqual(data["grown"], [])
        self.assertFalse(notes)


if __name__ == "__main__":
    unittest.main()
