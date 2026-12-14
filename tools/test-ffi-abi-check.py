"""Exercise the ABI check against a local Git tree, without creating a release tag."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).resolve().with_name("ffi-abi-check.py")
RELEASED = """typedef uint64_t SailInstance;
typedef uint64_t SailOperation;
typedef uint64_t SailSubscription;
void sail_example(SailInstance instance, SailOperation op, SailSubscription sub);
"""


class HandleTypes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.header = self.root / "sail-ffi/include/sail.h"
        self.header.parent.mkdir(parents=True)
        self.header.write_text(RELEASED)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "sail-ffi"], cwd=self.root, check=True)
        self.tree = subprocess.check_output(["git", "write-tree"], cwd=self.root, text=True).strip()

    def compare(self, text, code):
        self.header.write_text(text)
        run = subprocess.run([sys.executable, CHECK, self.tree], cwd=self.root,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stderr or run.stdout)
        return run.stdout

    def test_unchanged_prototypes_do_not_hide_a_changed_or_missing_handle(self):
        for handle in ("SailInstance", "SailOperation", "SailSubscription"):
            with self.subTest(handle=handle):
                declaration = f"typedef uint64_t {handle};"
                for replacement in (f"typedef uint32_t {handle};", ""):
                    self.assertIn(handle, self.compare(RELEASED.replace(declaration, replacement), 1))

    def test_new_handle_comments_and_spacing_are_compatible(self):
        now = RELEASED.replace("uint64_t ", "uint64_t /* handle */\n  ")
        self.compare(now + "typedef uint64_t SailExtra;\n", 0)


if __name__ == "__main__":
    unittest.main()
