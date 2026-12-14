"""Cargo pin discovery from local manifests only."""
from pathlib import Path
import runpy
import tempfile
import unittest


pins = runpy.run_path(str(Path(__file__).with_name("report.py")))["pins"]


class ManifestPins(unittest.TestCase):
    def test_read_the_dependency_not_key_order_comments_or_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text("""
[workspace.dependencies]
sample = { rev = "abcdef012345", git = "https://github.com/demo/tool.git" }
# old = { git = "https://github.com/demo/tool.git", rev = "111111111111" }

[workspace.metadata.example]
git = "https://github.com/demo/tool.git"
rev = "222222222222"
""")
            self.assertEqual(pins(root, "demo/tool"), {"abcdef012345": ["Cargo.toml"]})

    def test_patch_and_target_tables_deduplicate_per_file_and_skip_build_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target" / "checkout"
            root.mkdir(parents=True)
            (root / "Cargo.toml").write_text("""
[patch.crates-io]
one = { git = "https://github.com/demo/tool.git", rev = "1234567" }
two = { git = "https://github.com/demo/tool.git", rev = "1234567" }
""")
            for child in ("library", "target"):
                (root / child).mkdir()
                (root / child / "Cargo.toml").write_text("""
[target.'cfg(unix)'.build-dependencies.sample]
rev = '1234567'
git = 'https://github.com/demo/tool'
""")
            self.assertEqual(pins(root, "demo/tool"), {"1234567": ["Cargo.toml", "library/Cargo.toml"]})


if __name__ == "__main__":
    unittest.main()
