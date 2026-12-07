# AI Security Enhancer

A multi-agent AI tool that attacks your codebase, analyses what it finds, then patches and re-tests it.

**Try it online:** https://huggingface.co/spaces/kannan14122006/ai-security-enhancer. Paste or upload code and run a real AI scan in your browser. No install needed.

```
                ┌──────────────── 4 red-team agents (parallel) ───────────────┐
 Recon agent ──►│ injection │ auth/access-control │ secrets/crypto │ server-side│──► Analyst agent
                └──────────────────────────────────────────────────────────────┘        │
                                                                                        ▼
                                  report.md / report.json / fixes.diff ◄── Verifier ◄─► Fixer
                                                                         (re-attacks,  (exact
                                                                          up to N       search/replace
                                                                          rounds)       patches)
```

| Agent | Job |
|---|---|
| Recon | Maps the tech stack, entry points, trust boundaries and sensitive assets. |
| Injection attacker | SQL/command/code injection, SSTI, XSS, CRLF, ReDoS, prompt injection. |
| Auth attacker | Missing auth, IDOR, privilege escalation, sessions/JWT, CSRF, password storage. |
| Data-exposure attacker | Hard-coded secrets, weak crypto, insecure randomness, data leaks. |
| Server-side attacker | Path traversal, deserialization, SSRF, XXE, open redirect, debug mode, CORS, insecure config. |
| Analyst | Removes false positives, merges duplicates, assigns CWE, OWASP and CVSS, and ranks findings. |
| Fixer | Writes minimal patches as exact, unique search/replace edits. |
| Verifier | Tries to bypass each patch, flags regressions, and sends failures back to the Fixer. |

## AI backends

| Backend | Cost | Used for | Set |
|---|---|---|---|
| `groq` | Free tier | The online version, quick local runs | `GROQ_API_KEY` (free at [console.groq.com](https://console.groq.com/keys)), optional `GROQ_MODEL` (default `openai/gpt-oss-120b`) |
| `claude` | Paid | Best results on larger code | `ANTHROPIC_API_KEY`, optional `SECENHANCER_MODEL` |

The default is `claude` when `ANTHROPIC_API_KEY` is set, otherwise `groq`. Override with `SECENHANCER_BACKEND`.
On Groq, agents run one at a time and retry automatically when the free tier rate-limits them.

## Host it online for free (Hugging Face Spaces)

1. Create a free account at [huggingface.co](https://huggingface.co), then **New Space**. Pick **SDK: Docker** and the **Blank** template.
2. In the Space, add the two files from [`deploy/huggingface/`](deploy/huggingface/): `README.md` and `Dockerfile`.
   The Dockerfile pulls this GitHub repo when it builds.
3. Go to **Settings → Variables and secrets → New secret**, name it `GROQ_API_KEY`, and paste your free Groq key as the value.
4. Wait about 2 minutes for the build. The Space URL is the link to share.

In hosted mode (`SECENHANCER_HOSTED=1`), visitors paste or upload code, and nothing on the server can be read or written.
Each scan gets a private random ID. Scans are queued so only one runs at a time, each visitor gets 4 live scans per hour
(`SECENHANCER_SCANS_PER_HOUR`), and each scan is capped at 20,000 characters (`SECENHANCER_MAX_CHARS`). The root `Dockerfile`
also works on Render, Railway or Fly.io. To update the Space after pushing to GitHub, open its settings and click **Factory rebuild**.

## Setup

```bash
cd ai-security-enhancer
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
export GROQ_API_KEY=...        # free, or ANTHROPIC_API_KEY=... for Claude
```

## Web dashboard

```bash
.venv/bin/python -m secenhancer ui        # opens http://127.0.0.1:8765
```

The dashboard has:

- **Scan form**
- **Live agent pipeline**: each agent lights up as it runs
- **Live log**
- **Findings**: severity tiles, expandable cards with CVSS, the fix and the verifier's verdict
- **Patches**: diff viewer, *Apply* button and diff download
- **Raw red-team output**, plus manual and rejected items

Leave **Demo mode** on to replay a scripted scan of the bundled vulnerable app with no API key and no cost.
The server binds to 127.0.0.1 only and requires a per-session token, so other websites can't drive it.

## CLI usage

```bash
# Try it on the bundled, intentionally vulnerable Flask app
.venv/bin/python -m secenhancer scan demo/vulnerable_app

# Your own project: report + fixes.diff only (nothing written)
.venv/bin/python -m secenhancer scan ~/code/myapp

# Analyse only, no patches
.venv/bin/python -m secenhancer scan ~/code/myapp --no-fix

# Write verified patches to disk (originals backed up in the report dir)
.venv/bin/python -m secenhancer scan ~/code/myapp --apply
```

Options: `--effort low|medium|high|xhigh|max` (default `high`), `--max-rounds N` fix/verify loops (default 2),
`--max-chars` size limit, `--out DIR`, `-y` to skip the confirmation prompt (needed in CI).

Exit codes: `0` clean or all fixed · `1` unfixed critical/high findings remain (fails CI) · `2` usage error · `3` API error.

## Safety design

- **Dry run by default.** Patches land in `fixes.diff`; `--apply` is opt-in.
- `--apply` **refuses to write** if the verifier flagged any regression, or if a file changed on disk during the scan.
- Edits must match **exactly one** location, and each fix applies **all-or-nothing**.
- A finding counts as "fixed" only if its patch actually applied **and** the verifier couldn't bypass it.
- `.env`, `.pem`, `.key` and similar files are **never sent** to the API. Other source files are sent, including any secrets hard-coded in them; that is how they get found.
- Only scan code you own or are authorised to assess. The agents work on source code only. They never send traffic to live systems.

## Under the hood

- Claude backend: model `claude-opus-5-5` (change with `SECENHANCER_MODEL`), adaptive thinking, streaming.
- Groq backend: standard-library HTTP only, strict JSON-schema output, backoff on 429, missing fields filled conservatively.
- Strict JSON-schema structured outputs for every agent (`secenhancer/schemas.py`).
- All agents share a common prefix (the system prompt plus the code), so the Recon call caches it and the parallel attackers read it from the cache.
- Server-side refusal fallback (`fallbacks: "default"`) so a declined request goes to a fallback model instead of failing.
- Token usage and an estimated cost are printed and saved in `report.json`.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
