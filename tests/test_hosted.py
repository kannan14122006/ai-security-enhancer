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


class AnalystBudget(unittest.TestCase):
    def test_handoff_fits_free_tier_budget(self):
        from secenhancer import agents
        raw = []
        for i in range(32):
            raw.append({"agent": f"a{i % 4}", "title": f"Finding number {i} with a reasonably long title here",
                        "vuln_class": "SQL injection", "cwe": f"CWE-{89 + i % 6}", "file": "app.py",
                        "line_start": i % 12, "line_end": i % 12 + 2, "vulnerable_code": "x" * 200,
                        "attack_scenario": "An attacker sends a crafted request that reaches the sink unsanitised. " * 5,
                        "exploit_payload": "curl 'http://localhost/x?q=' + payload " * 6, "preconditions": "none",
                        "confidence": ["low", "medium", "high"][i % 3]})
        items = agents.compact_raw(raw, 9000)
        self.assertLessEqual(len(agents._dump(items)), 9000)
        self.assertTrue(items and all(it["confidence"] == "high" for it in items[:3]))  # most confident kept first
        self.assertEqual(len(agents.compact_raw(raw)), 32)  # no budget: nothing dropped
        # exact duplicates (same file, CWE, line) from two agents merge into one entry
        dup = [dict(raw[0], agent="x"), dict(raw[0], agent="y")]
        merged = agents.compact_raw(dup, 9000)
        self.assertEqual([m["agent"] for m in merged], ["x, y"])


    def test_fixer_runs_in_batches_on_free_tier(self):
        from pathlib import Path
        from secenhancer import orchestrator
        from secenhancer.demo_data import make_demo_call
        cb = Codebase.load(Path(__file__).parent.parent / "demo" / "vulnerable_app", 600_000)
        demo = make_demo_call(cb, delay=0)
        sizes = []

        def call(agent, task, *a, **k):
            if agent == "fixer":
                sizes.append(task.count('"id":"SEC-'))
            return demo(agent, task, *a, **k)
        with mock.patch.object(llm, "FIX_BATCH", 5):
            r = orchestrator.run(cb, call=call, max_rounds=1)
        self.assertEqual(sizes, [5, 4])
        self.assertFalse(r.agent_errors)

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


    def test_413_waits_then_shrinks_allowance(self):
        import io, urllib.error
        ok = GroqTests._resp(None, '{"entry_points": [], "tech_stack": ["py"]}')
        seen = []

        def fake(req, timeout=0):
            seen.append(json.loads(req.data)["max_completion_tokens"])
            if len(seen) <= 2:
                raise urllib.error.HTTPError("u", 413, "big", {}, io.BytesIO(
                    b'{"error":{"message":"Limit 8000, Requested 8554"}}'))
            return ok
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
             mock.patch("urllib.request.urlopen", side_effect=fake), \
             mock.patch("time.sleep"), mock.patch("secenhancer.orchestrator.log"):
            r = llm._call_groq("recon", "t", schemas.RECON, None)
        self.assertEqual(r["tech_stack"], ["py"])
        self.assertEqual(seen[:2], [16000, 16000])  # first retry only waits
        self.assertLess(seen[2], 8000)  # second retry also asks for a smaller allowance

    def test_413_twice_gives_friendly_error(self):
        import io, urllib.error
        def fake(req, timeout=0):
            raise urllib.error.HTTPError("u", 413, "big", {}, io.BytesIO(b'{"error":{"message":"Requested 9000"}}'))
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
             mock.patch("urllib.request.urlopen", side_effect=fake), \
             mock.patch("time.sleep"), mock.patch("secenhancer.orchestrator.log"):
            with self.assertRaisesRegex(llm.BackendError, "9000 tokens requested"):
                llm._call_groq("recon", "t", schemas.RECON, None)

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

