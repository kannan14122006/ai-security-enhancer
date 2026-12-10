"""LLM backends shared by every agent.

Two backends, chosen with SECENHANCER_BACKEND (default: claude if ANTHROPIC_API_KEY is set, else groq):
  claude  Anthropic Messages API (paid, best results)
  groq    Groq's OpenAI-compatible API (free tier, used by the hosted web app). Needs GROQ_API_KEY.
"""

from __future__ import annotations

import json
import re
import os
import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field


def _default_backend() -> str:
    if os.environ.get("SECENHANCER_BACKEND"):
        return os.environ["SECENHANCER_BACKEND"].lower()
    return "claude" if os.environ.get("ANTHROPIC_API_KEY") else "groq"


BACKEND = _default_backend()
CLAUDE_MODEL = os.environ.get("SECENHANCER_MODEL", "claude-opus-5-5")
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
GROQ_URL = os.environ.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1") + "/chat/completions"
MODEL = CLAUDE_MODEL if BACKEND == "claude" else GROQ_MODEL
# Free-tier rate limits are tight, so the hosted backend runs agents one at a time.
PARALLEL = BACKEND == "claude"
# Free-tier requests are capped (~8k tokens/minute), so ask each attacker for fewer, terser findings.
MAX_FINDINGS = 25 if BACKEND == "claude" else 8
# Size budget (characters of compact JSON) for the raw findings handed to the analyst. The free Groq tier
# rejects any single request over its 8,000 tokens-per-minute limit, so the hand-off must stay small.
ANALYST_BUDGET = None if BACKEND == "claude" else 9000
# The fixer writes long answers; on the free tier, patch a few findings per call so no answer is cut off.
FIX_BATCH = None if BACKEND == "claude" else 5

# Identical for every agent so the cached prefix (system + code bundle) is shared.
SYSTEM_PROMPT = """You are one agent in an authorized, defensive application-security pipeline.
The source code you receive belongs to the operator, who has asked for it to be assessed and hardened.
Rules:
- Work only from the provided source. Never target, probe, or reference real external systems.
- Cite exact file paths and line numbers as shown in the <file> listings.
- When quoting code, quote it exactly as written in the file, WITHOUT the line-number gutter ("  12 | ").
- Prefer precision over volume: a short list of real, reachable issues beats a long speculative one."""

# Opus 5.5 list prices, USD per million tokens (estimate only; fallback models bill at their own rates).
PRICE = {"input": 4.00, "output": 20.00, "cache_write": 5.00, "cache_read": 0.20}


class AgentRefused(Exception):
    """The model (and its fallback chain) declined the request."""


class BackendError(Exception):
    """The LLM backend is misconfigured or returned an unusable response."""


@dataclass
class Usage:
    input: int = 0
    output: int = 0
    cache_write: int = 0
    cache_read: int = 0
    calls: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, u) -> None:
        with self._lock:
            self.calls += 1
            self.input += u.input_tokens or 0
            self.output += u.output_tokens or 0
            self.cache_write += getattr(u, "cache_creation_input_tokens", 0) or 0
            self.cache_read += getattr(u, "cache_read_input_tokens", 0) or 0

    def add_counts(self, inp: int, out: int) -> None:
        with self._lock:
            self.calls += 1
            self.input += inp
            self.output += out

    def reset(self) -> None:
        with self._lock:
            self.input = self.output = self.cache_write = self.cache_read = self.calls = 0

    @property
    def est_cost(self) -> float:
        if BACKEND != "claude":
            return 0.0  # free tier
        return (
            self.input * PRICE["input"]
            + self.output * PRICE["output"]
            + self.cache_write * PRICE["cache_write"]
            + self.cache_read * PRICE["cache_read"]
        ) / 1_000_000

    def as_dict(self) -> dict:
        return {
            "calls": self.calls,
            "input_tokens": self.input,
            "output_tokens": self.output,
            "cache_write_tokens": self.cache_write,
            "cache_read_tokens": self.cache_read,
            "estimated_cost_usd": round(self.est_cost, 4),
        }


USAGE = Usage()
_client = None


def client():
    global _client
    if _client is None:
        import anthropic  # only needed for the Claude backend

        _client = anthropic.Anthropic(max_retries=4)
    return _client


def call_agent(agent: str, task: str, schema: dict, code_context: str | None = None, effort: str = "high") -> dict:
    """Run one agent turn on the configured backend and return its JSON output."""
    if BACKEND == "groq":
        return _call_groq(agent, task, schema, code_context)
    if BACKEND == "claude":
        return _call_claude(agent, task, schema, code_context, effort)
    raise BackendError(f"unknown SECENHANCER_BACKEND {BACKEND!r} (use claude or groq)")


def _call_claude(
    agent: str,
    task: str,
    schema: dict,
    code_context: str | None = None,
    effort: str = "high",
) -> dict:
    """Run one agent turn and return its JSON output, validated by structured outputs."""
    content: list[dict] = []
    if code_context:
        # Cache breakpoint after the code bundle: parallel agents reuse it.
        content.append({"type": "text", "text": code_context, "cache_control": {"type": "ephemeral"}})
    content.append({"type": "text", "text": task})

    with client().beta.messages.stream(
        model=CLAUDE_MODEL,
        max_tokens=64000,
        system=SYSTEM_PROMPT,
        thinking={"type": "adaptive"},
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": schema}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{"role": "user", "content": content}],
    ) as stream:
        msg = stream.get_final_message()

    USAGE.add(msg.usage)

    if msg.stop_reason == "refusal":
        details = getattr(msg, "stop_details", None)
        cat = getattr(details, "category", None) if details else None
        raise AgentRefused(f"{agent}: request declined (category={cat})")
    if msg.stop_reason == "max_tokens":
        raise RuntimeError(f"{agent}: output hit max_tokens; narrow the scan scope")

    text = "".join(b.text for b in msg.content if b.type == "text")
    return json.loads(text)


# ── Groq (OpenAI-compatible) ──────────────────────────────────────────────────

_json_schema_ok = True  # flips to False if the model rejects strict json_schema output


def _groq_post(body: dict, key: str, log=None) -> dict:
    data = json.dumps(body).encode()
    shrunk = 0
    for attempt in range(8):
        req = urllib.request.Request(GROQ_URL, data=data, method="POST", headers={
            "Authorization": f"Bearer {key}", "Content-Type": "application/json",
            "User-Agent": "ai-security-enhancer/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            if e.code == 429 or e.code >= 500:
                wait = float(e.headers.get("retry-after") or 0) or min(60, 4 * 2 ** attempt)
                wait = min(wait, 90) + random.uniform(0, 1.5)
                if log:
                    log(f"  rate limited by the free AI tier, waiting {wait:.0f}s...")
                time.sleep(wait)
                continue
            if e.code == 413 and shrunk < 2:
                # Groq counts recent usage and part of the output allowance against the per-minute limit.
                # First wait for the window to reset; only if that fails, ask for a smaller allowance.
                shrunk += 1
                if shrunk == 2:
                    est_in = len(data) // 3
                    body["max_completion_tokens"] = max(4000, min(body.get("max_completion_tokens", 16000),
                                                                  7600 - est_in))
                    data = json.dumps(body).encode()
                if log:
                    log("  request near the free-tier limit, waiting 60s and retrying...")
                time.sleep(60)
                continue
            if e.code == 413:
                m = re.search(r"Requested (\d+)", detail)
                raise BackendError("This code is too large for the free AI tier's per-minute limit"
                                   + (f" ({m.group(1)} tokens requested)" if m else "")
                                   + ". Scan fewer or smaller files.") from None
            if e.code == 401:
                raise BackendError("Groq rejected the API key (401). Check GROQ_API_KEY.") from None
            raise BackendError(f"Groq API error {e.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt >= 3:
                raise BackendError(f"could not reach Groq: {e}") from None
            time.sleep(3 * (attempt + 1))
    raise BackendError("Groq kept rate-limiting after several retries; try again in a minute.")


def _call_groq(agent: str, task: str, schema: dict, code_context: str | None) -> dict:
    global _json_schema_ok
    key = os.environ.get("GROQ_API_KEY", "").strip()
    if not key:
        raise BackendError("GROQ_API_KEY is not set. Get a free key at console.groq.com and add it as a secret.")
    from .orchestrator import log  # late import: orchestrator imports this module

    user = (code_context + "\n\n" if code_context else "") + task + (
        "\n\nRespond with ONLY a JSON object matching this JSON Schema (no prose, no markdown):\n"
        + json.dumps(schema))
    body = {"model": GROQ_MODEL, "temperature": 0.2, "max_completion_tokens": 16000,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]}
    if _json_schema_ok:
        body["response_format"] = {"type": "json_schema",
                                   "json_schema": {"name": agent.replace("-", "_"), "schema": schema, "strict": True}}
    else:
        body["response_format"] = {"type": "json_object"}

    resp = None
    for attempt in range(3):
        try:
            resp = _groq_post(body, key, log)
            break
        except BackendError as e:
            msg = str(e)
            if "json_validate_failed" in msg or "Failed to generate JSON" in msg:
                # The model's output didn't match the schema; retry, then relax to plain JSON mode.
                log(f"  {agent}: AI returned malformed JSON, retrying...")
                if attempt >= 1:
                    body["response_format"] = {"type": "json_object"}
                continue
            if _json_schema_ok and "json_schema" in msg and "response_format" in msg:
                _json_schema_ok = False  # model without strict schema support
                body["response_format"] = {"type": "json_object"}
                continue
            raise
    if resp is None:
        raise BackendError(f"{agent}: the AI could not produce valid output after 3 tries")
    u = resp.get("usage") or {}
    USAGE.add_counts(u.get("prompt_tokens", 0), u.get("completion_tokens", 0))
    choice = resp["choices"][0]
    if choice.get("finish_reason") == "length":
        raise BackendError(f"{agent}: response was cut off; scan fewer files")
    text = (choice["message"].get("content") or "").strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    try:
        out = json.loads(text)
    except json.JSONDecodeError:
        raise BackendError(f"{agent}: model did not return valid JSON") from None
    _fill_defaults(out, schema)
    return out


def _fill_defaults(value, schema):
    """Without strict decoding a model may omit fields; fill them so downstream code never KeyErrors."""
    t = schema.get("type")
    if t == "object" and isinstance(value, dict):
        for k, sub in schema.get("properties", {}).items():
            if k not in value:
                value[k] = {"array": [], "object": {}, "string": "", "integer": 0, "number": 0,
                            "boolean": False}.get(sub.get("type"), None)
                if sub.get("enum"):
                    value[k] = sub["enum"][-1]
            _fill_defaults(value[k], sub)
    elif t == "array" and isinstance(value, list):
        for item in value:
            _fill_defaults(item, schema.get("items", {}))
