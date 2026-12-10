"""Multi-agent pipeline: recon -> parallel red team -> analyst -> fixer <-> verifier."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable

from . import agents, schemas
from .codebase import Codebase
from . import llm
from .llm import USAGE, call_agent
from .patcher import EditResult, apply_edits

# Subscribers receive dict events: {"kind": "log"|"agent", ...}. Used by the web UI.
listeners: list[Callable[[dict], None]] = []


def emit(event: dict) -> None:
    event["t"] = time.time()
    for fn in list(listeners):
        try:
            fn(event)
        except Exception:
            pass


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)
    emit({"kind": "log", "msg": msg})


def agent_state(name: str, status: str, detail: str = "") -> None:
    emit({"kind": "agent", "name": name, "status": status, "detail": detail})


@dataclass
class RunResult:
    recon: dict = field(default_factory=dict)
    raw_findings: list[dict] = field(default_factory=list)
    agent_errors: dict[str, str] = field(default_factory=dict)
    analysis: dict = field(default_factory=dict)
    fixes: list[dict] = field(default_factory=list)
    unfixable: list[dict] = field(default_factory=list)
    edit_results: list[EditResult] = field(default_factory=list)
    verification: dict = field(default_factory=dict)
    rounds: int = 0


def run(cb: Codebase, effort: str = "high", max_rounds: int = 2, fix: bool = True,
        call: Callable[..., dict] = call_agent) -> RunResult:
    r = RunResult()
    ctx = cb.render()

    # 1. Recon (also warms the prompt cache for the parallel attackers)
    log("Recon agent mapping attack surface...")
    agent_state("recon", "running")
    r.recon = call("recon", agents.RECON, schemas.RECON, ctx, effort="medium")
    agent_state("recon", "done", f"{len(r.recon['entry_points'])} entry points")
    log(f"  {len(r.recon['entry_points'])} entry points, stack: {', '.join(r.recon['tech_stack'])}")

    # 2. Red team in parallel
    workers = len(agents.ATTACKERS) if llm.PARALLEL else 1
    log(f"Launching {len(agents.ATTACKERS)} red-team agents"
        + (" in parallel..." if workers > 1 else " (one at a time to respect free-tier rate limits)..."))
    for name in agents.ATTACKERS:
        agent_state(name, "running")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(call, name, agents.attack_task(name, r.recon), schemas.ATTACK, ctx, effort): name
            for name in agents.ATTACKERS
        }
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                found = fut.result()["findings"]
                for f in found:
                    f["agent"] = name
                r.raw_findings.extend(found)
                agent_state(name, "done", f"{len(found)} findings")
                log(f"  {name}: {len(found)} findings")
            except Exception as e:  # one failed agent must not sink the run
                r.agent_errors[name] = f"{type(e).__name__}: {e}"
                agent_state(name, "failed", str(e)[:120])
                log(f"  {name}: FAILED ({e})")

    if not r.raw_findings:
        log("No findings from the red team.")
        return r

    # 3. Analyst triage
    log(f"Analyst agent triaging {len(r.raw_findings)} raw findings...")
    if llm.ANALYST_BUDGET is not None:
        kept = len(agents.compact_raw(r.raw_findings, llm.ANALYST_BUDGET))
        if kept < len(r.raw_findings):
            log(f"  merged duplicates / trimmed to {kept} to fit the free AI tier")
    agent_state("analyst", "running")
    r.analysis = call("analyst", agents.analyst_task(r.raw_findings), schemas.ANALYSIS, ctx, effort)
    confirmed = r.analysis["confirmed"]
    agent_state("analyst", "done", f"{len(confirmed)} confirmed / {len(r.analysis['rejected'])} rejected")
    log(f"  confirmed {len(confirmed)}, rejected {len(r.analysis['rejected'])}")
    if not fix or not confirmed:
        return r

    # 4. Fix / verify loop. A failure here keeps the findings instead of losing the whole scan.
    try:
        _fix_loop(r, cb, confirmed, effort, max_rounds, call)
    except Exception as e:
        r.agent_errors["fixer/verifier"] = f"{type(e).__name__}: {e}"
        for n in ("fixer", "verifier"):
            agent_state(n, "failed", "see log")
        log(f"Fix/verify phase stopped early ({e}). Findings above are still valid; "
            "patches applied so far are in the diff.")
    _done_log()
    return r


def _done_log() -> None:
    u = USAGE.as_dict()
    log(f"Done. {u['calls']} API calls, {u['input_tokens'] + u['cache_read_tokens'] + u['cache_write_tokens']:,} input / "
        f"{u['output_tokens']:,} output tokens, "
        + (f"est. ${u['estimated_cost_usd']:.2f}" if llm.BACKEND == "claude" else "free tier ($0.00)"))


def _fix_loop(r: RunResult, cb: Codebase, confirmed: list, effort: str, max_rounds: int, call) -> None:
    pending, feedback = confirmed, None
    by_id = {f["id"]: f for f in confirmed}
    for rnd in range(1, max_rounds + 1):
        r.rounds = rnd
        log(f"Round {rnd}: fixer agent patching {len(pending)} findings...")
        agent_state("fixer", "running", f"round {rnd}")
        size = llm.FIX_BATCH or len(pending)
        batches = [pending[i:i + size] for i in range(0, len(pending), size)]
        applied, proposed, failed = [], 0, []
        for bi, batch in enumerate(batches):
            ids = {f["id"] for f in batch}
            fb = None
            if feedback:
                fb = [x for x in feedback if x.get("finding_id") in ids or (bi == 0 and "regression" in x)] or None
            if len(batches) > 1:
                log(f"  batch {bi + 1}/{len(batches)}: {', '.join(sorted(ids))}")
            try:
                # Each batch sees the code with the earlier batches' patches already applied.
                out = call("fixer", agents.fix_task(batch, fb), schemas.FIX, cb.render(), effort)
            except Exception as e:
                failed.append(e)
                if len(failed) == len(batches):
                    raise  # nothing worked: let run() report the fix phase as failed
                r.agent_errors["fixer"] = f"{len(failed)} of {len(batches)} batches failed: {e}"
                log(f"  batch {bi + 1} failed ({e}); continuing with the rest")
                continue
            r.unfixable.extend(u for u in out["unfixable"] if u not in r.unfixable)
            proposed += len(out["fixes"])
            for fx in out["fixes"]:
                res = apply_edits(cb, fx["finding_id"], fx["edits"])
                r.edit_results.extend(res)
                fx["round"] = rnd
                fx["applied"] = bool(res) and all(x.ok for x in res)
                r.fixes.append(fx)
                if fx["applied"]:
                    applied.append(fx)
                else:
                    log(f"  {fx['finding_id']}: patch did not apply ({'; '.join(x.reason for x in res if not x.ok)})")
        agent_state("fixer", "done", f"round {rnd}: {len(applied)}/{proposed} applied")
        log(f"  applied {len(applied)}/{proposed} fixes")

        log("Verifier agent re-attacking patched code...")
        agent_state("verifier", "running", f"round {rnd}")
        all_applied = [f for f in r.fixes if f["applied"]]
        r.verification = call(
            "verifier", agents.verify_task(confirmed, all_applied), schemas.VERIFY, cb.render(), effort
        )
        # Never trust a "fixed" verdict for a finding whose patch did not actually land.
        patched_ids = set()
        for f in all_applied:
            patched_ids.add(f["finding_id"])
            patched_ids.update(f.get("also_fixes", []))
        for x in r.verification["results"]:
            if x["status"] == "fixed" and x["finding_id"] not in patched_ids:
                x["status"] = "not_fixed"
                x["evidence"] = "No patch for this finding was applied. " + x["evidence"]
        open_items = [x for x in r.verification["results"] if x["status"] != "fixed"]
        n_fixed = len(r.verification["results"]) - len(open_items)
        agent_state("verifier", "done", f"round {rnd}: {n_fixed}/{len(r.verification['results'])} fixed")
        log(f"  fixed {n_fixed}/{len(r.verification['results'])}, "
            f"regressions: {len(r.verification['regressions'])}")

        unfixable_ids = {u["finding_id"] for u in r.unfixable}
        retry = [x for x in open_items if x["finding_id"] in by_id and x["finding_id"] not in unfixable_ids]
        if not retry and not r.verification["regressions"]:
            break
        pending = [by_id[x["finding_id"]] for x in retry]
        feedback = retry + [{"regression": g} for g in r.verification["regressions"]]
        if not pending and r.verification["regressions"]:
            pending = confirmed  # regressions only: let the fixer see everything
