"""Role prompts for each agent in the pipeline."""

import json

from . import llm


def _cut(v, n: int):
    v = str(v or "")
    return v if len(v) <= n else v[: n - 1] + "…"


def _dump(x) -> str:
    # Compact JSON: every agent already sees the code, so the hand-offs stay small (free-tier token limits).
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False)


_CONF = {"high": 0, "medium": 1, "low": 2}


def compact_raw(raw: list[dict], budget: int | None = None) -> list[dict]:
    """Shrink raw findings for the analyst. With a budget (chars of compact JSON): merge exact duplicates,
    shorten free-text fields, then keep the most confident findings until the hand-off fits."""
    if budget is not None:
        merged: dict = {}
        for f in raw:
            k = (f.get("file"), str(f.get("cwe")).upper(), f.get("line_start"))
            if k in merged:
                agents = merged[k].setdefault("_agents", [merged[k].get("agent")])
                if f.get("agent") not in agents:
                    agents.append(f.get("agent"))
            else:
                merged[k] = dict(f)
        raw = sorted(merged.values(), key=lambda f: _CONF.get(f.get("confidence"), 3))

    def build(scen: int, pay: int) -> list[dict]:
        return [{"n": i, "agent": ", ".join(f["_agents"]) if f.get("_agents") else f.get("agent"),
                 "title": f.get("title"), "class": f.get("vuln_class"), "cwe": f.get("cwe"), "file": f.get("file"),
                 "lines": [f.get("line_start"), f.get("line_end")], "confidence": f.get("confidence"),
                 "scenario": _cut(f.get("attack_scenario"), scen), "payload": _cut(f.get("exploit_payload"), pay)}
                for i, f in enumerate(raw, 1)]

    items = build(220, 120)
    if budget is None:
        return items
    for scen, pay in ((140, 80), (80, 40)):
        if len(_dump(items)) <= budget:
            return items
        items = build(scen, pay)
    while len(items) > 1 and len(_dump(items)) > budget:
        items.pop()  # least confident last
    return items


def compact_findings(findings: list[dict], guidance: bool = True) -> list[dict]:
    out = []
    for c in findings:
        d = {"id": c.get("id"), "title": c.get("title"), "cwe": c.get("cwe"), "severity": c.get("severity"),
             "file": c.get("file"), "lines": [c.get("line_start"), c.get("line_end")]}
        if guidance:
            d["fix_guidance"] = _cut(c.get("fix_guidance"), 400)
        out.append(d)
    return out

RECON = """ROLE: Recon agent.
Map the attack surface of the codebase above. Identify the tech stack, every entry point that accepts
external input (HTTP routes, CLI args, message consumers, file/env readers, deserializers), trust
boundaries, sensitive assets (credentials, PII, money, admin functions), and concrete hints telling the
red-team agents where to dig. Return JSON only."""

_ATTACK_COMMON = """
METHOD: Think like an attacker targeting a local test instance of this code. For each candidate, trace
attacker-controlled input from source to sink, check for sanitisation or guards on the way, and keep it
only if it is actually reachable. For each finding give: the exact vulnerable code (quoted, no gutter),
a concrete attack scenario, an example payload/request that would demonstrate it against a local test
instance, and preconditions. Keep every text field brief (one or two sentences). Report at most
{max_findings} findings, the most severe first; return an empty list rather than speculate.

RECON MAP (from the recon agent):
{recon}

Return JSON only."""

ATTACKERS = {
    "injection-attacker": """ROLE: Red-team agent — injection specialist.
Hunt for: SQL/NoSQL/LDAP injection, OS command injection, code injection (eval/exec), server-side
template injection, XSS (reflected/stored/DOM), header/CRLF injection, log injection, prompt injection
into LLM calls, unsafe regex (ReDoS).""",
    "auth-attacker": """ROLE: Red-team agent — authentication & access-control specialist.
Hunt for: missing authentication, broken authorization / IDOR, privilege escalation, session fixation,
weak session or JWT handling (alg=none, unsigned, no expiry), CSRF, password storage flaws, missing
rate limiting on auth, insecure password reset, mass assignment.""",
    "data-exposure-attacker": """ROLE: Red-team agent — secrets, crypto & data-exposure specialist.
Hunt for: hard-coded credentials/API keys/tokens, weak or misused crypto (MD5/SHA1 for passwords, ECB,
static IVs, homemade crypto), insecure randomness for security tokens, sensitive data in logs or error
messages, verbose stack traces, PII leakage in responses, missing TLS verification.""",
    "server-side-attacker": """ROLE: Red-team agent — server-side & configuration specialist.
Hunt for: path traversal / arbitrary file read-write, unrestricted file upload, insecure deserialization
(pickle, yaml.load, Java/PHP unserialize), SSRF, XXE, open redirect, debug mode / admin consoles left on,
permissive CORS, missing security headers, insecure defaults in Docker/CI/infra config, risky or
outdated dependency pins, resource exhaustion.""",
}


def attack_task(agent: str, recon: dict) -> str:
    return ATTACKERS[agent] + _ATTACK_COMMON.format(recon=_dump(recon), max_findings=llm.MAX_FINDINGS)


def analyst_task(raw: list[dict]) -> str:
    return f"""ROLE: Security analyst agent.
Several red-team agents attacked the codebase above and reported the raw findings below. Your job:
1. Verify each finding against the actual code. Reject false positives, unreachable paths, and issues
   already mitigated — say why in `rejected`.
2. Merge duplicates (same root cause) into one confirmed finding; list every reporting agent in
   `source_agents`.
3. For each confirmed finding assign an id (SEC-001, SEC-002, ... ordered by severity), CWE, OWASP Top 10
   (2021) category, a CVSS v3.1 vector and base score, and a severity consistent with that score.
4. Write precise `fix_guidance` naming the secure pattern to use (e.g. parameterised queries, not
   "sanitise input").
5. Summarise overall risk in `risk_summary`.

RAW FINDINGS (compact; the quoted code is in the listing above):
{_dump(compact_raw(raw, llm.ANALYST_BUDGET))}

Return JSON only."""


def fix_task(findings: list[dict], feedback: list[dict] | None = None) -> str:
    fb = ""
    if feedback:
        fb = f"""
A previous fix attempt was verified and these findings are NOT fully fixed yet. The code above already
contains the earlier patches; build on it. Verifier feedback:
{_dump(feedback)}
"""
    return f"""ROLE: Remediation engineer agent.
Write minimal, production-quality patches for the confirmed findings below against the code above.
Rules for `edits`:
- `old` must be copied EXACTLY from the current file (no line-number gutter), and must occur exactly
  once in that file — include enough surrounding lines to make it unique.
- `new` is the full replacement text for that span, keeping the file's indentation and style.
- Edits to existing files only. Add needed imports via an edit too.
- Never let two fixes touch overlapping text. If findings share code, fix them in one entry and list
  the others in `also_fixes`.
- Prefer standard-library or already-used libraries; list anything new in `new_dependencies`.
- Read secrets from environment variables / config rather than hard-coding replacements.
- Preserve existing behaviour for legitimate input.
If a finding cannot be safely fixed in code (needs infra change, design decision), put it in
`unfixable` with the reason.
{fb}
FINDINGS:
{_dump(compact_findings(findings))}

Return JSON only."""


def verify_task(findings: list[dict], fixes: list[dict]) -> str:
    return f"""ROLE: Verification agent (adversarial re-test).
The code above is the PATCHED codebase. For every finding below, try to bypass the fix as an attacker
would (encoding tricks, alternate entry points, edge cases) and decide: fixed, partially_fixed, or
not_fixed, with evidence. Also check the patches for regressions: new vulnerabilities, broken logic,
syntax errors, missing imports. Report regressions only if real.

FINDINGS:
{_dump(compact_findings(findings, guidance=False))}

APPLIED FIXES (explanations; the patched code is in the listing above):
{_dump([{"finding_id": f.get("finding_id"), "also_fixes": f.get("also_fixes", []),
         "explanation": _cut(f.get("explanation"), 300)} for f in fixes])}

Return JSON only."""
