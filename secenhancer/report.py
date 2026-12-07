"""Markdown + JSON reports."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .codebase import Codebase
from .llm import MODEL, USAGE
from .orchestrator import RunResult

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def write(out: Path, target: str, cb: Codebase, r: RunResult, diff: str, applied: list[str]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    data = {
        "target": target,
        "model": MODEL,
        "files_scanned": list(cb.original),
        "files_skipped": cb.skipped,
        "recon": r.recon,
        "raw_findings": r.raw_findings,
        "agent_errors": r.agent_errors,
        "analysis": r.analysis,
        "fixes": r.fixes,
        "unfixable": r.unfixable,
        "edit_results": [asdict(e) for e in r.edit_results],
        "verification": r.verification,
        "fix_rounds": r.rounds,
        "files_written": applied,
        "usage": USAGE.as_dict(),
    }
    (out / "report.json").write_text(json.dumps(data, indent=2))
    if diff:
        (out / "fixes.diff").write_text(diff)
    (out / "report.md").write_text(_markdown(target, cb, r, bool(diff), applied))


def _markdown(target: str, cb: Codebase, r: RunResult, has_diff: bool, applied: list[str]) -> str:
    confirmed = r.analysis.get("confirmed", [])
    status = {x["finding_id"]: x for x in r.verification.get("results", [])}
    fixes = {}
    for f in r.fixes:
        fixes[f["finding_id"]] = f
        for other in f.get("also_fixes", []):
            fixes.setdefault(other, f)
    counts = {s: sum(1 for c in confirmed if c["severity"] == s) for s in SEV_ORDER}

    L = [f"# Security assessment: `{target}`", ""]
    L += [f"Model: `{MODEL}` · files scanned: {len(cb.original)} · fix rounds: {r.rounds} · "
          f"est. API cost: ${USAGE.est_cost:.2f}", ""]
    if r.analysis.get("risk_summary"):
        L += ["## Risk summary", "", r.analysis["risk_summary"], ""]
    L += ["| Severity | " + " | ".join(SEV_ORDER) + " |", "|---|" + "---|" * len(SEV_ORDER),
          "| Count | " + " | ".join(str(counts[s]) for s in SEV_ORDER) + " |", ""]

    if confirmed:
        L += ["## Findings", "", "| ID | Severity | CVSS | Title | Location | Fix status |", "|---|---|---|---|---|---|"]
        for c in confirmed:
            st = status.get(c["id"], {}).get("status", "not fixed" if c["id"] not in fixes else "unverified")
            L.append(f"| {c['id']} | {c['severity']} | {c['cvss_score']} | {c['title']} | "
                     f"`{c['file']}:{c['line_start']}` | {st} |")
        L.append("")
        for c in confirmed:
            L += [f"### {c['id']} — {c['title']}", "",
                  f"- **Severity:** {c['severity']} ({c['cvss_score']}, `{c['cvss_vector']}`)",
                  f"- **CWE / OWASP:** {c['cwe']} / {c['owasp']}",
                  f"- **Location:** `{c['file']}` lines {c['line_start']}–{c['line_end']}",
                  f"- **Found by:** {', '.join(c['source_agents'])}", "",
                  f"**Exploitability.** {c['exploitability']}", "",
                  f"**Impact.** {c['impact']}", "",
                  f"**Fix guidance.** {c['fix_guidance']}", ""]
            fx = fixes.get(c["id"])
            if fx:
                L += [f"**Applied fix** ({'applied' if fx['applied'] else 'FAILED to apply'}). {fx['explanation']}", ""]
                if fx["residual_risk"]:
                    L += [f"_Residual risk:_ {fx['residual_risk']}", ""]
            v = status.get(c["id"])
            if v:
                L += [f"**Verification: {v['status']}.** {v['evidence']}", ""]

    if r.unfixable:
        L += ["## Needs manual remediation", ""] + [f"- **{u['finding_id']}**: {u['reason']}" for u in r.unfixable] + [""]
    regs = r.verification.get("regressions", [])
    if regs:
        L += ["## Regressions flagged by verifier", ""] + [
            f"- `{g['file']}:{g['line']}` ({g['severity']}): {g['description']}" for g in regs] + [""]
    if r.analysis.get("rejected"):
        L += ["## Rejected as false positives", ""] + [f"- {x['title']}: {x['reason']}" for x in r.analysis["rejected"]] + [""]
    if r.agent_errors:
        L += ["## Agent errors", ""] + [f"- {k}: {v}" for k, v in r.agent_errors.items()] + [""]
    L += ["## Patches", ""]
    if applied:
        L.append("Written to disk (backups in `backup/`): " + ", ".join(f"`{p}`" for p in applied))
    elif has_diff:
        L.append("Not written to disk. Review `fixes.diff`, then apply with `git apply fixes.diff` "
                 "or re-run with `--apply`.")
    else:
        L.append("No patches produced.")
    if cb.skipped:
        L += ["", "## Skipped files", ""] + [f"- {s}" for s in cb.skipped]
    return "\n".join(L) + "\n"
