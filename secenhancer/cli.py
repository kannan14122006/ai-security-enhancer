"""Command-line entry point: python -m secenhancer scan <path>"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import orchestrator, report
from .codebase import Codebase, TooLarge
from . import llm
from .llm import MODEL, USAGE, AgentRefused, BackendError
from .patcher import unified_diff, write_to_disk


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secenhancer", description="Multi-agent AI security assessment and auto-remediation")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="attack, analyse and fix a codebase you own")
    s.add_argument("path", type=Path)
    s.add_argument("--apply", action="store_true", help="write verified patches to disk (backups kept)")
    s.add_argument("--no-fix", action="store_true", help="stop after analysis; no patches")
    s.add_argument("--max-rounds", type=int, default=2, help="fix/verify iterations (default 2)")
    s.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default="high")
    s.add_argument("--max-chars", type=int, default=600_000, help="refuse codebases larger than this")
    s.add_argument("--out", type=Path, help="report directory (default ./secenhancer-report-<time>)")
    s.add_argument("-y", "--yes", action="store_true", help="skip the cost confirmation prompt")
    u = sub.add_parser("ui", help="open the local web dashboard")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--host", default="127.0.0.1", help="bind address (0.0.0.0 only with SECENHANCER_HOSTED=1)")
    u.add_argument("--no-browser", action="store_true")
    a = p.parse_args(argv)

    if a.cmd == "ui":
        from .web import serve
        serve(a.port, not a.no_browser, a.host)
        return 0

    try:
        cb = Codebase.load(a.path, a.max_chars)
    except (FileNotFoundError, TooLarge) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    est_tokens = cb.char_count // 4
    print(f"Target: {a.path}  ({len(cb.original)} files, ~{est_tokens:,} tokens)  model: {MODEL}")
    for sk in cb.skipped:
        print(f"  skipped: {sk}")
    print("Pipeline: recon -> 4 parallel red-team agents -> analyst"
          + ("" if a.no_fix else f" -> fixer/verifier x{a.max_rounds}"))
    print(f"Source code will be sent to the {'Claude' if llm.BACKEND == 'claude' else 'Groq'} API.")
    if not a.yes:
        if not sys.stdin.isatty():
            print("Non-interactive: pass --yes to confirm.", file=sys.stderr)
            return 2
        if input("Proceed? [y/N] ").strip().lower() != "y":
            return 1

    out = a.out or Path(f"secenhancer-report-{time.strftime('%Y%m%d-%H%M%S')}")
    try:
        r = orchestrator.run(cb, effort=a.effort, max_rounds=a.max_rounds, fix=not a.no_fix)
    except (AgentRefused, BackendError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except Exception as e:
        if type(e).__module__.startswith("anthropic"):
            name = type(e).__name__
            hint = " Set ANTHROPIC_API_KEY." if name == "AuthenticationError" else ""
            print(f"error: Claude API {name}: {e}.{hint}", file=sys.stderr)
            return 3
        raise

    diff = unified_diff(cb)
    written: list[str] = []
    if a.apply and diff:
        regs = r.verification.get("regressions", [])
        if regs:
            print(f"Verifier flagged {len(regs)} regression(s); NOT writing to disk. Review fixes.diff.")
        else:
            written = write_to_disk(cb, out / "backup")
            print(f"Patched {len(written)} file(s) on disk; originals in {out / 'backup'}")

    report.write(out, str(a.path), cb, r, diff, written)
    confirmed = r.analysis.get("confirmed", [])
    fixed = sum(1 for x in r.verification.get("results", []) if x["status"] == "fixed")
    print(f"\n{len(confirmed)} confirmed findings, {fixed} verified fixed. "
          f"Est. cost ${USAGE.est_cost:.2f}. Report: {out / 'report.md'}")
    return 1 if any(c["severity"] in ("critical", "high") for c in confirmed) and fixed < len(confirmed) else 0


if __name__ == "__main__":
    raise SystemExit(main())
