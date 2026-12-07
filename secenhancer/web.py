"""Web dashboard: python -m secenhancer ui

Two modes:
  local   (default) binds 127.0.0.1, can scan a folder path on this machine and apply patches to disk.
  hosted  (SECENHANCER_HOSTED=1) for a public deployment such as a Hugging Face Space. Visitors paste or
          upload code; nothing on the server's filesystem can be scanned or written. Each scan gets a
          random job id so visitors only see their own results. Scans run one at a time (queued) and
          each visitor IP is rate-limited.

Every API call needs a per-process token embedded in the served page plus a JSON content type, so other
websites cannot drive the API from a visitor's browser (a cross-origin request with these headers needs
a CORS preflight, which this server never approves).
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import time
import webbrowser
from collections import OrderedDict, defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import llm, orchestrator, report
from .codebase import Codebase
from .llm import USAGE
from .patcher import unified_diff, write_to_disk

PKG = Path(__file__).parent
DEMO_PATH = PKG.parent / "demo" / "vulnerable_app"
TOKEN = secrets.token_urlsafe(24)
HOSTED = os.environ.get("SECENHANCER_HOSTED") == "1"
MAX_CHARS = int(os.environ.get("SECENHANCER_MAX_CHARS", "20000" if HOSTED else "600000"))
MAX_BODY = 2_000_000
LIVE_PER_HOUR = int(os.environ.get("SECENHANCER_SCANS_PER_HOUR", "4"))
MAX_QUEUE = 5
REPORTS = Path(os.environ.get("SECENHANCER_REPORTS", tempfile.gettempdir() if HOSTED else PKG.parent))

SCAN_LOCK = threading.Lock()  # orchestrator listeners and USAGE are global: one scan at a time
JOBS: "OrderedDict[str, Job]" = OrderedDict()
JOBS_LOCK = threading.Lock()
HITS: dict[str, deque] = defaultdict(deque)


class Job:
    def __init__(self, demo: bool):
        self.id = secrets.token_urlsafe(16)
        self.lock = threading.Lock()
        self.state = "queued"  # queued | running | done | error
        self.events: list[dict] = []
        self.agents: dict[str, dict] = {}
        self.result: dict | None = None
        self.error = ""
        self.cb: Codebase | None = None
        self.out: Path | None = None
        self.demo = demo
        self.applied: list[str] = []

    def on_event(self, ev: dict) -> None:
        with self.lock:
            self.events.append(dict(ev))
            if ev["kind"] == "agent":
                self.agents[ev["name"]] = {"status": ev["status"], "detail": ev["detail"]}

    def snapshot(self, since: int) -> dict:
        with self.lock:
            return {"state": self.state, "events": self.events[since:], "next": len(self.events),
                    "agents": self.agents, "result": self.result if self.state == "done" else None,
                    "error": self.error, "demo": self.demo, "applied": self.applied}


def _queued() -> int:
    with JOBS_LOCK:
        return sum(1 for j in JOBS.values() if j.state in ("queued", "running"))


def _run(job: Job, load, effort: str, rounds: int) -> None:
    if not SCAN_LOCK.acquire(blocking=False):
        job.on_event({"kind": "log", "msg": "Another scan is running; you are in the queue...", "t": time.time()})
        SCAN_LOCK.acquire()
    try:
        job.state = "running"
        orchestrator.listeners.clear()
        orchestrator.listeners.append(job.on_event)
        cb = load()
        job.cb = cb
        call = orchestrator.call_agent
        if job.demo:
            from .demo_data import make_demo_call
            call = make_demo_call(cb)
        USAGE.reset()
        orchestrator.log(f"Loaded {len(cb.original)} file(s), ~{cb.char_count // 4:,} tokens"
                         + (" [DEMO MODE: scripted agents, no API calls]" if job.demo else f" · AI: {llm.MODEL}"))
        for sk in cb.skipped:
            orchestrator.log(f"  skipped {sk}")
        r = orchestrator.run(cb, effort=effort, max_rounds=rounds, call=call)
        out = REPORTS / f"secenhancer-report-{time.strftime('%Y%m%d-%H%M%S')}-{job.id[:6]}"
        diff = unified_diff(cb)
        report.write(out, "upload" if HOSTED else str(cb.root), cb, r, diff, [])
        data = json.loads((out / "report.json").read_text())
        data["diff"] = diff
        data["report_dir"] = "" if HOSTED else str(out)
        data["patched_files"] = {p: cb.current[p] for p in cb.original if cb.current[p] != cb.original[p]}
        with job.lock:
            job.out, job.result, job.state = out, data, "done"
    except Exception as e:
        with job.lock:
            job.error, job.state = f"{type(e).__name__}: {e}", "error"
        orchestrator.log(f"ERROR: {e}")
    finally:
        orchestrator.listeners.clear()
        SCAN_LOCK.release()


def _rate_ok(ip: str, demo: bool) -> bool:
    if not HOSTED:
        return True
    now, limit = time.time(), (30 if demo else LIVE_PER_HOUR)
    q = HITS[f"{ip}:{demo}"]
    while q and q[0] < now - 3600:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


class Handler(BaseHTTPRequestHandler):
    server_version = "secenhancer"

    def log_message(self, *a):  # keep the terminal quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if not HOSTED:  # Hugging Face shows the app inside an iframe on its own page
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors "
                         + ("https://huggingface.co https://*.hf.space" if HOSTED else "'none'"))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode())

    def _host_ok(self) -> bool:
        if HOSTED:  # behind the platform's proxy; protection comes from the token + JSON content type
            return True
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _authed(self) -> bool:
        return self._host_ok() and secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN)

    def _ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "")
        return fwd.split(",")[0].strip() if HOSTED and fwd else self.client_address[0]

    def _job(self, jid: str) -> Job | None:
        with JOBS_LOCK:
            return JOBS.get(jid)

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        u = urlparse(self.path)
        if u.path == "/":
            html = (PKG / "ui.html").read_text()
            for k, v in {"__TOKEN__": TOKEN, "__MODEL__": llm.MODEL, "__DEMO_PATH__": "" if HOSTED else str(DEMO_PATH),
                         "__HOSTED__": "true" if HOSTED else "false", "__MAX_CHARS__": str(MAX_CHARS),
                         "__BACKEND__": llm.BACKEND}.items():
                html = html.replace(k, v)
            return self._send(200, html.encode(), "text/html; charset=utf-8")
        if u.path == "/healthz":
            return self._json(200, {"ok": True})
        if u.path == "/api/status":
            if not self._authed():
                return self._json(403, {"error": "forbidden"})
            q = parse_qs(u.query)
            job = self._job(q.get("job", [""])[0])
            if not job:
                return self._json(404, {"error": "unknown scan id (the server may have restarted)"})
            return self._json(200, job.snapshot(int(q.get("since", ["0"])[0])))
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._authed() or self.headers.get("Content-Type") != "application/json":
            return self._json(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > MAX_BODY:
            return self._json(413, {"error": "upload too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "bad json"})
        if self.path == "/api/scan":
            return self._scan(body)
        if self.path == "/api/apply":
            return self._apply(body)
        self._json(404, {"error": "not found"})

    def _scan(self, body: dict):
        demo = bool(body.get("demo"))
        effort = body.get("effort", "high")
        if effort not in ("low", "medium", "high", "xhigh", "max"):
            return self._json(400, {"error": "bad effort"})
        try:
            rounds = max(1, min(3, int(body.get("rounds", 2))))
        except (TypeError, ValueError):
            return self._json(400, {"error": "bad rounds"})

        if demo:
            def load():
                return Codebase.load(DEMO_PATH, 600_000)
        elif body.get("files"):
            files = body["files"]
            if not isinstance(files, dict) or len(files) > 200:
                return self._json(400, {"error": "send at most 200 files"})
            try:  # validate now so the visitor gets the error immediately
                Codebase.from_files(files, MAX_CHARS)
            except Exception as e:
                return self._json(400, {"error": str(e)})

            def load():
                return Codebase.from_files(files, MAX_CHARS)
        elif not HOSTED and body.get("path"):
            path = Path(str(body["path"])).expanduser()
            if not path.exists():
                return self._json(400, {"error": f"path not found: {path}"})

            def load():
                return Codebase.load(path, MAX_CHARS)
        else:
            return self._json(400, {"error": "paste or upload some code first" if HOSTED else "enter a path"})

        if not demo and llm.BACKEND == "groq" and not os.environ.get("GROQ_API_KEY"):
            return self._json(400, {"error": "The AI key is not configured on this server (GROQ_API_KEY). "
                                             "Demo mode still works."})
        if _queued() >= MAX_QUEUE:
            return self._json(429, {"error": "The server is busy with other scans. Try again in a few minutes."})
        if not _rate_ok(self._ip(), demo):
            return self._json(429, {"error": "Scan limit reached for this hour. Try again later or use demo mode."})

        job = Job(demo)
        with JOBS_LOCK:
            JOBS[job.id] = job
            while len(JOBS) > 50:
                JOBS.popitem(last=False)
        threading.Thread(target=_run, args=(job, load, effort, rounds), daemon=True).start()
        return self._json(200, {"ok": True, "job": job.id})

    def _apply(self, body: dict):
        job = self._job(str(body.get("job", "")))
        if HOSTED:
            return self._json(400, {"error": "The online version never writes files. Download the patch instead."})
        if not job or job.state != "done" or not job.cb or not job.result:
            return self._json(400, {"error": "no finished scan"})
        if job.demo:
            return self._json(400, {"error": "Apply is disabled in demo mode so the demo app stays vulnerable. "
                                             "Download the diff instead."})
        if job.cb.root == Path("upload"):
            return self._json(400, {"error": "Uploaded code has no files on disk to patch. Download the patch."})
        if job.result["verification"].get("regressions"):
            return self._json(400, {"error": "verifier flagged regressions; review the diff manually"})
        try:
            written = write_to_disk(job.cb, job.out / "backup")
        except RuntimeError as e:
            return self._json(409, {"error": str(e)})
        job.applied = written
        return self._json(200, {"written": written, "backup": str(job.out / "backup")})


def serve(port: int = 8765, open_browser: bool = True, host: str = "127.0.0.1") -> None:
    port = int(os.environ.get("PORT", port))
    if host != "127.0.0.1" and not HOSTED:
        raise SystemExit("Refusing to listen on a public address outside hosted mode (set SECENHANCER_HOSTED=1).")
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}/"
    print(f"AI Security Enhancer UI running at {url}  mode={'hosted' if HOSTED else 'local'} "
          f"backend={llm.BACKEND} model={llm.MODEL}  (Ctrl+C to stop)", flush=True)
    if open_browser and not HOSTED:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
