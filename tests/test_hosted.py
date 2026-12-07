import json
import os
import unittest
from unittest import mock

from secenhancer import llm, schemas
from secenhancer.codebase import Codebase, TooLarge


class UploadTests(unittest.TestCase):
    def test_path_traversal_and_secrets_are_dropped(self):
        cb = Codebase.from_files({"../../etc/app.py": "x=1", "src/.env": "K=1", "k.pem": "-", "a.txt": "hi",
                                  "node_modules/x.js": "1"}, 10_000)
        self.assertEqual(list(cb.original), ["etc/app.py"])
        self.assertTrue(any(".env" in s for s in cb.skipped))

    def test_limits(self):
        with self.assertRaises(TooLarge):
            Codebase.from_files({"a.py": "x" * 101}, 100)
        with self.assertRaises(FileNotFoundError):
            Codebase.from_files({".env": "x"}, 100)


class GroqTests(unittest.TestCase):
    def _resp(self, content, finish="stop"):
        body = json.dumps({"choices": [{"finish_reason": finish, "message": {"content": content}}],
                           "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
        m = mock.MagicMock()
        m.__enter__.return_value.read.return_value = body
        return m

    def test_parses_and_fills_missing_fields(self):
        out = '```json\n{"results": [{"finding_id": "SEC-1"}]}\n```'
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
             mock.patch("urllib.request.urlopen", return_value=self._resp(out)):
            r = llm._call_groq("verifier", "t", schemas.VERIFY, "code")
        self.assertEqual(r["regressions"], [])
        self.assertEqual(r["results"][0]["status"], "not_fixed")  # conservative default
        self.assertEqual(r["results"][0]["evidence"], "")

    def test_missing_key(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": ""}):
            with self.assertRaises(llm.BackendError):
                llm._call_groq("recon", "t", schemas.RECON, None)

    def test_truncated(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
             mock.patch("urllib.request.urlopen", return_value=self._resp("{", "length")):
            with self.assertRaises(llm.BackendError):
                llm._call_groq("recon", "t", schemas.RECON, None)


if __name__ == "__main__":
    unittest.main()


class GroqRetryTests(unittest.TestCase):
    def test_malformed_json_is_retried_then_relaxed(self):
        import io, urllib.error
        def bad():
            return urllib.error.HTTPError("u", 400, "bad", {}, io.BytesIO(
                b'{"error":{"message":"Failed to generate JSON.","code":"json_validate_failed"}}'))
        ok = GroqTests._resp(None, '{"entry_points": [], "tech_stack": ["py"]}')
        seen = []

        def fake(req, timeout=0):
            seen.append(json.loads(req.data)["response_format"]["type"])
            if len(seen) < 3:
                raise bad()
            return ok
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
             mock.patch("urllib.request.urlopen", side_effect=fake), \
             mock.patch("secenhancer.orchestrator.log"):
            r = llm._call_groq("recon", "t", schemas.RECON, None)
        self.assertEqual(r["tech_stack"], ["py"])
        self.assertEqual(seen, ["json_schema", "json_schema", "json_object"])


class FixPhaseFailureTests(unittest.TestCase):
    def test_findings_survive_fixer_crash(self):
        from pathlib import Path
        from secenhancer import orchestrator
        from secenhancer.demo_data import make_demo_call
        cb = Codebase.load(Path(__file__).parent.parent / "demo" / "vulnerable_app", 600_000)
        demo = make_demo_call(cb, delay=0)

        def call(agent, *a, **k):
            if agent == "fixer":
                raise llm.BackendError("boom")
            return demo(agent, *a, **k)
        r = orchestrator.run(cb, call=call)
        self.assertEqual(len(r.analysis["confirmed"]), 9)
        self.assertIn("fixer/verifier", r.agent_errors)
