"""Scripted agent responses for the bundled demo app, so the UI can be explored without an API key.

Patches are real exact-match edits against demo/vulnerable_app/app.py and go through the normal patcher.
"""

from __future__ import annotations

import random
import time

from .codebase import Codebase

APP = "app.py"


def _line(cb: Codebase, snippet: str) -> int:
    for i, line in enumerate(cb.original[APP].splitlines(), 1):
        if snippet in line:
            return i
    return 1


def make_demo_call(cb: Codebase, delay: float = 1.0):
    L = lambda s: _line(cb, s)  # noqa: E731
    state = {"fixer": 0, "verifier": 0}

    def F(title, cls, cwe, snip, scenario, payload, conf="high"):
        n = L(snip)
        return {"title": title, "vuln_class": cls, "cwe": cwe, "file": APP, "line_start": n, "line_end": n,
                "vulnerable_code": snip, "attack_scenario": scenario, "exploit_payload": payload,
                "preconditions": "Network access to the app", "confidence": conf}

    def C(id_, title, cwe, owasp, snip, sev, vec, score, agents_, guidance):
        n = L(snip)
        return {"id": id_, "title": title, "cwe": cwe, "owasp": owasp, "file": APP, "line_start": n, "line_end": n,
                "severity": sev, "cvss_vector": vec, "cvss_score": score,
                "exploitability": "Reachable from an unauthenticated HTTP request with a single crafted parameter.",
                "impact": {"critical": "Full compromise of the host or database.",
                           "high": "Disclosure of sensitive data or account takeover.",
                           "medium": "Limited data exposure or phishing assistance."}[sev],
                "reasoning": "Attacker-controlled input reaches the sink with no validation on the path.",
                "fix_guidance": guidance, "source_agents": agents_}

    attacks = {
        "injection-attacker": [
            F("SQL injection in /login", "sqli", "CWE-89", "SELECT id FROM users WHERE name",
              "Username is interpolated into SQL; attacker logs in as any user.", "username=admin'--"),
            F("OS command injection in /ping", "cmdi", "CWE-78", '"ping -c 1 " + host',
              "host is concatenated into a shell command.", "/ping?host=127.0.0.1;id"),
            F("Server-side template injection in /hello", "ssti", "CWE-1336", 'render_template_string("<h1>Hello',
              "name is compiled as a Jinja2 template, enabling code execution.", "/hello?name={{7*7}}"),
        ],
        "auth-attacker": [
            F("Unauthenticated access to user PII (IDOR)", "idor", "CWE-639", "SELECT id, name, email, ssn",
              "Any visitor can enumerate /user/<id> and read SSNs.", "/user/1 ... /user/9999"),
            F("Predictable session token", "weak-token", "CWE-330", "random.random()",
              "random.random() is not cryptographically secure.", "Predict tokens from observed outputs", "medium"),
            F("SQL injection in /login", "sqli", "CWE-89", "SELECT id FROM users WHERE name",
              "Auth bypass via injected quote.", "username=' OR 1=1--"),
        ],
        "data-exposure-attacker": [
            F("Hard-coded Flask secret key and API token", "secret", "CWE-798", 'app.secret_key = "super',
              "Secret key in source allows forging session cookies.", "Sign a cookie with the leaked key"),
            F("Unsalted MD5 password hashing", "weak-hash", "CWE-916", "hashlib.md5(",
              "MD5 hashes crack instantly with rainbow tables.", "hashcat -m 0"),
            F("Username reflected in login error", "info-leak", "CWE-209", 'login failed for {user}',
              "Reflected input aids enumeration.", "username=<probe>", "low"),
        ],
        "server-side-attacker": [
            F("Insecure deserialization in /import", "deserialization", "CWE-502", "pickle.loads(",
              "Arbitrary pickle payload executes code on load.", "POST a crafted pickle with __reduce__"),
            F("Path traversal in /download", "path-traversal", "CWE-22", 'os.path.join("/srv/files", name)',
              "../ sequences escape the files directory.", "/download?file=../../etc/passwd"),
            F("Open redirect in /go", "open-redirect", "CWE-601", 'redirect(request.args.get("next"',
              "next is used unvalidated for phishing redirects.", "/go?next=https://evil.example"),
            F("Debug mode enabled on all interfaces", "misconfig", "CWE-489", 'debug=True',
              "Werkzeug debugger exposes an interactive console.", "Trigger an error, use the console"),
        ],
    }

    analysis = {
        "risk_summary": "The app is critically exposed: three independent remote-code-execution paths (command "
                        "injection, template injection, pickle deserialization) plus SQL injection authentication "
                        "bypass. Any internet-facing deployment should be considered compromised.",
        "confirmed": [
            C("SEC-001", "OS command injection in /ping", "CWE-78", "A03:2021 Injection", '"ping -c 1 " + host',
              "critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, ["injection-attacker"],
              "Pass an argument list to subprocess without shell=True; use '--' to end options."),
            C("SEC-002", "Insecure deserialization (pickle) in /import", "CWE-502",
              "A08:2021 Software and Data Integrity Failures", "pickle.loads(", "critical",
              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, ["server-side-attacker"],
              "Replace pickle with json for untrusted data."),
            C("SEC-003", "Server-side template injection in /hello", "CWE-1336", "A03:2021 Injection",
              'render_template_string("<h1>Hello', "critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8,
              ["injection-attacker"], "Use a constant template and pass name as a context variable."),
            C("SEC-004", "SQL injection + weak password hashing in /login", "CWE-89", "A03:2021 Injection",
              "SELECT id FROM users WHERE name", "critical", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1,
              ["injection-attacker", "auth-attacker", "data-exposure-attacker"],
              "Parameterised query; verify with werkzeug check_password_hash; secrets.token_urlsafe tokens."),
            C("SEC-005", "Hard-coded secret key and API token", "CWE-798",
              "A07:2021 Identification and Authentication Failures", 'app.secret_key = "super', "high",
              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1, ["data-exposure-attacker"],
              "Load secrets from environment variables; rotate the leaked values."),
            C("SEC-006", "Path traversal in /download", "CWE-22", "A01:2021 Broken Access Control",
              'os.path.join("/srv/files", name)', "high", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5,
              ["server-side-attacker"], "Use flask.send_from_directory, which rejects traversal."),
            C("SEC-007", "Unauthenticated access to user PII (IDOR)", "CWE-639", "A01:2021 Broken Access Control",
              "SELECT id, name, email, ssn", "high", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5,
              ["auth-attacker"], "Require authentication and check the caller owns the record; drop SSN from the response."),
            C("SEC-008", "Werkzeug debugger exposed on 0.0.0.0", "CWE-489", "A05:2021 Security Misconfiguration",
              "debug=True", "high", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, ["server-side-attacker"],
              "Bind to localhost and gate debug behind an environment variable."),
            C("SEC-009", "Open redirect in /go", "CWE-601", "A01:2021 Broken Access Control",
              'redirect(request.args.get("next"', "medium", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1,
              ["server-side-attacker"], "Only allow relative paths on the same host."),
        ],
        "rejected": [
            {"title": "Username reflected in login error (as XSS)",
             "reason": "Response is JSON with application/json content type, so it is not rendered as HTML. "
                       "The enumeration aspect is folded into SEC-004."},
        ],
    }

    fixes_r1 = {
        "fixes": [
            {"finding_id": "SEC-001", "also_fixes": [], "explanation": "Call ping with an argument list and no shell; '--' stops option injection.",
             "edits": [{"file": APP, "old": 'subprocess.check_output("ping -c 1 " + host, shell=True)',
                        "new": 'subprocess.check_output(["ping", "-c", "1", "--", host], timeout=5)'}],
             "new_dependencies": [], "residual_risk": "Users can still ping arbitrary hosts; consider an allowlist."},
            {"finding_id": "SEC-002", "also_fixes": [], "explanation": "Parse preferences as JSON instead of unpickling.",
             "edits": [{"file": APP, "old": "import pickle\n", "new": "import json\n"},
                       {"file": APP, "old": "prefs = pickle.loads(request.get_data())",
                        "new": "prefs = json.loads(request.get_data() or b\"{}\")"}],
             "new_dependencies": [], "residual_risk": ""},
            {"finding_id": "SEC-003", "also_fixes": [], "explanation": "Constant template with auto-escaped variable.",
             "edits": [{"file": APP, "old": 'render_template_string("<h1>Hello " + name + "</h1>")',
                        "new": 'render_template_string("<h1>Hello {{ name }}</h1>", name=name)'}],
             "new_dependencies": [], "residual_risk": ""},
            {"finding_id": "SEC-004", "also_fixes": [], "explanation": "Parameterised lookup, salted hash verification, CSPRNG token, generic error.",
             "edits": [
                 {"file": APP, "old": "import hashlib\n", "new": "import secrets\n"},
                 {"file": APP, "old": "import random\n", "new": ""},
                 {"file": APP, "old": "from flask import Flask, request, send_file, render_template_string, redirect\n",
                  "new": "from flask import Flask, request, send_from_directory, render_template_string, redirect\n"
                         "from werkzeug.security import check_password_hash\n"},
                 {"file": APP, "old": '    pw = hashlib.md5(request.form["password"].encode()).hexdigest()\n'
                                      "    row = db.execute(f\"SELECT id FROM users WHERE name = '{user}' AND pw = '{pw}'\").fetchone()\n"
                                      "    if row:\n        token = str(random.random())\n",
                  "new": '    row = db.execute("SELECT id, pw_hash FROM users WHERE name = ?", (user,)).fetchone()\n'
                         '    if row and check_password_hash(row[1], request.form["password"]):\n'
                         "        token = secrets.token_urlsafe(32)\n"},
                 {"file": APP, "old": 'return {"error": f"login failed for {user}"}, 401',
                  "new": 'return {"error": "invalid credentials"}, 401'}],
             "new_dependencies": [], "residual_risk": "Existing MD5 hashes must be migrated (force reset); schema now needs pw_hash."},
            {"finding_id": "SEC-005", "also_fixes": [], "explanation": "Read secrets from the environment.",
             "edits": [{"file": APP, "old": 'app.secret_key = "super-secret-key-123"\nADMIN_API_TOKEN = "demo-admin-token-not-real"',
                        "new": 'app.secret_key = os.environ["FLASK_SECRET_KEY"]\nADMIN_API_TOKEN = os.environ.get("ADMIN_API_TOKEN")'}],
             "new_dependencies": [], "residual_risk": "The leaked values must be rotated; they remain in git history."},
            {"finding_id": "SEC-006", "also_fixes": [], "explanation": "send_from_directory rejects paths escaping the base dir.",
             "edits": [{"file": APP, "old": 'return send_file(os.path.join("/srv/files", name))',
                        "new": 'return send_from_directory("/srv/files", name or "")'}],
             "new_dependencies": [], "residual_risk": ""},
            {"finding_id": "SEC-008", "also_fixes": [], "explanation": "Localhost bind; debug only when FLASK_DEBUG=1.",
             "edits": [{"file": APP, "old": 'app.run(host="0.0.0.0", debug=True)',
                        "new": 'app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")'}],
             "new_dependencies": [], "residual_risk": ""},
            {"finding_id": "SEC-009", "also_fixes": [], "explanation": "Only allow paths starting with a single slash.",
             "edits": [{"file": APP, "old": '    return redirect(request.args.get("next", "/"))',
                        "new": '    target = request.args.get("next", "/")\n'
                               '    if not target.startswith("/") or target.startswith("//"):\n'
                               '        target = "/"\n'
                               "    return redirect(target)"}],
             "new_dependencies": [], "residual_risk": ""},
        ],
        "unfixable": [{"finding_id": "SEC-007", "reason": "The app has no authentication or ownership model; "
                       "fixing IDOR needs a design decision (who may read which user). Drop SSN from the response "
                       "and add login_required + ownership checks once auth exists."}],
    }

    fixes_r2 = {
        "fixes": [
            {"finding_id": "SEC-009", "also_fixes": [], "explanation": "Parse the URL and reject any scheme, host, or backslash so browsers can't normalise it to another origin.",
             "edits": [{"file": APP, "old": "import subprocess\n", "new": "import subprocess\nfrom urllib.parse import urlsplit\n"},
                       {"file": APP, "old": '    if not target.startswith("/") or target.startswith("//"):\n',
                        "new": '    parts = urlsplit(target)\n'
                               '    if parts.scheme or parts.netloc or "\\\\" in target or not target.startswith("/"):\n'}],
             "new_dependencies": [], "residual_risk": ""},
        ],
        "unfixable": [],
    }

    def verify(rnd):
        res = []
        for c in analysis["confirmed"]:
            st, ev, by = "fixed", "Patched sink no longer reachable with attacker input.", "Replayed original payload"
            if c["id"] == "SEC-007":
                st, ev, by = "not_fixed", "Endpoint still unauthenticated (manual remediation).", "/user/2"
            if c["id"] == "SEC-009" and rnd == 1:
                st, ev, by = "partially_fixed", "Browsers normalise '/\\evil.example' to '//evil.example', bypassing the prefix check.", "/go?next=/\\evil.example"
            res.append({"finding_id": c["id"], "status": st, "bypass_attempt": by, "evidence": ev})
        return {"overall": "All RCE paths closed." + (" Open redirect still bypassable." if rnd == 1 else ""),
                "results": res, "regressions": []}

    def call(agent, task, schema, code_context=None, effort="high"):
        time.sleep(delay * random.uniform(0.8, 2.2))
        if agent == "recon":
            return {"summary": "Flask web app with SQLite.", "tech_stack": ["Python", "Flask", "SQLite"],
                    "entry_points": [{"file": APP, "line": L(f"route(\"{p}"), "kind": "http", "description": p}
                                     for p in ["/login", "/user", "/ping", "/download", "/hello", "/import", "/go"]],
                    "trust_boundaries": ["HTTP request -> app"], "sensitive_assets": ["user SSNs", "session key"],
                    "focus_hints": ["shell=True in /ping", "pickle in /import"]}
        if agent in attacks:
            return {"findings": attacks[agent]}
        if agent == "analyst":
            return analysis
        if agent == "fixer":
            state["fixer"] += 1
            return fixes_r1 if state["fixer"] == 1 else fixes_r2
        if agent == "verifier":
            state["verifier"] += 1
            return verify(state["verifier"])
        raise ValueError(agent)

    return call
