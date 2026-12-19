"""Negative controls for the offline preflight. No real credentials or user paths."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from check_package import check_tree, notebook_flags, text_flags


class PreflightTests(unittest.TestCase):
    def test_sensitive_patterns(self):
        examples = [
            "a" * 64,
            "Z" + chr(58) + chr(92) + "example",
            "x" + "@" + "example.invalid",
            "/" + "home" + "/example",
            "gh" + "p_" + "x" * 25,
            "pass" + "word" + " = " + repr("placeholder"),
        ]
        for example in examples:
            self.assertTrue(text_flags(example))

    def test_outputs_and_attachments(self):
        document = json.loads((ROOT / "review.ipynb").read_text())
        self.assertFalse(notebook_flags(document))
        code = next(c for c in document["cells"] if c["cell_type"] == "code")
        code["outputs"] = [{}]
        self.assertIn("executed code", notebook_flags(document))
        code["outputs"] = []
        document["cells"][0]["attachments"] = {"extra": {}}
        self.assertIn("cell metadata or attachment", notebook_flags(document))

    def test_reject_extra_file(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "unreviewed.dat").write_bytes(b"x")
            self.assertIn("unexpected entry, link or special file", check_tree(root))

