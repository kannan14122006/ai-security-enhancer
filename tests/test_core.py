import tempfile
import unittest
from pathlib import Path

from secenhancer import schemas
from secenhancer.codebase import Codebase, TooLarge
from secenhancer.patcher import apply_edits, unified_diff, write_to_disk


def make(files):
    d = Path(tempfile.mkdtemp())
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    return d


class PatcherTests(unittest.TestCase):
    def setUp(self):
        self.dir = make({"a.py": "x = 1\ny = eval(s)\n", "b.py": "z = 2\nz = 2\n", ".env": "K=1"})
        self.cb = Codebase.load(self.dir, 10_000)

    def test_env_never_loaded(self):
        self.assertNotIn(".env", self.cb.original)
        self.assertTrue(any(".env" in s for s in self.cb.skipped))

    def test_render_has_gutter(self):
        self.assertIn('2 | y = eval(s)', self.cb.render())

    def test_apply_unique(self):
        res = apply_edits(self.cb, "SEC-001", [{"file": "a.py", "old": "eval(s)", "new": "ast.literal_eval(s)"}])
        self.assertTrue(res[0].ok)
        self.assertIn("+y = ast.literal_eval(s)", unified_diff(self.cb))

    def test_ambiguous_rejected(self):
        res = apply_edits(self.cb, "SEC-002", [{"file": "b.py", "old": "z = 2", "new": "z = 3"}])
        self.assertFalse(res[0].ok)
        self.assertEqual(self.cb.current, self.cb.original)

    def test_atomic_rollback(self):
        res = apply_edits(self.cb, "SEC-003", [
            {"file": "a.py", "old": "x = 1", "new": "x = 2"},
            {"file": "a.py", "old": "missing", "new": "?"},
        ])
        self.assertFalse(any(r.ok for r in res))
        self.assertEqual(self.cb.current, self.cb.original)

    def test_write_with_backup(self):
        apply_edits(self.cb, "SEC-001", [{"file": "a.py", "old": "x = 1", "new": "x = 9"}])
        bak = Path(tempfile.mkdtemp())
        self.assertEqual(write_to_disk(self.cb, bak), ["a.py"])
        self.assertIn("x = 9", (self.dir / "a.py").read_text())
        self.assertIn("x = 1", (bak / "a.py").read_text())

    def test_too_large(self):
        with self.assertRaises(TooLarge):
            Codebase.load(self.dir, 5)


class SchemaTests(unittest.TestCase):
    def test_strict(self):
        def walk(s):
            if s.get("type") == "object":
                self.assertFalse(s["additionalProperties"])
                self.assertEqual(set(s["required"]), set(s["properties"]))
                for v in s["properties"].values():
                    walk(v)
            if s.get("type") == "array":
                walk(s["items"])
        for name in ("RECON", "ATTACK", "ANALYSIS", "FIX", "VERIFY"):
            walk(getattr(schemas, name))


if __name__ == "__main__":
    unittest.main()
