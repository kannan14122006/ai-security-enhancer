"""Apply agent-proposed edits safely: exact, unique matches only; diff and back up before writing."""

from __future__ import annotations

import difflib
import shutil
from dataclasses import dataclass
from pathlib import Path

from .codebase import Codebase


@dataclass
class EditResult:
    finding_id: str
    file: str
    ok: bool
    reason: str = ""


def apply_edits(cb: Codebase, finding_id: str, edits: list[dict]) -> list[EditResult]:
    """Apply one fix's edits atomically: all succeed or none are kept."""
    staged = dict(cb.current)
    results = []
    for e in edits:
        f, old, new = e["file"], e["old"], e["new"]
        if f not in staged:
            results.append(EditResult(finding_id, f, False, "file not in scanned set"))
            continue
        if not old:
            results.append(EditResult(finding_id, f, False, "empty 'old' text"))
            continue
        n = staged[f].count(old)
        if n != 1:
            results.append(EditResult(finding_id, f, False, f"'old' text matched {n} times (need exactly 1)"))
            continue
        staged[f] = staged[f].replace(old, new, 1)
        results.append(EditResult(finding_id, f, True))
    if results and all(r.ok for r in results):
        cb.current = staged
    elif any(r.ok for r in results):
        for r in results:
            if r.ok:
                r.ok, r.reason = False, "rolled back: another edit in this fix failed"
    return results


def unified_diff(cb: Codebase) -> str:
    chunks = []
    for path, orig in cb.original.items():
        new = cb.current[path]
        if new != orig:
            chunks.extend(difflib.unified_diff(
                orig.splitlines(keepends=True), new.splitlines(keepends=True),
                fromfile=f"a/{path}", tofile=f"b/{path}",
            ))
    return "".join(chunks)


def write_to_disk(cb: Codebase, backup_dir: Path) -> list[str]:
    written = []
    for path, orig in cb.original.items():
        new = cb.current[path]
        if new == orig:
            continue
        target = cb.root / path
        if target.read_text(encoding="utf-8") != orig:
            raise RuntimeError(f"{path} changed on disk during the scan; refusing to overwrite")
        bak = backup_dir / path
        bak.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, bak)
        target.write_text(new, encoding="utf-8")
        written.append(path)
    return written
