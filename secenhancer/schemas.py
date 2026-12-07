"""JSON schemas for each agent's structured output (strict: all fields required, no extras)."""


def obj(props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


S = {"type": "string"}
I = {"type": "integer"}
N = {"type": "number"}
SL = {"type": "array", "items": S}


def enum(*v):
    return {"type": "string", "enum": list(v)}


RECON = obj({
    "summary": S,
    "tech_stack": SL,
    "entry_points": {"type": "array", "items": obj({"file": S, "line": I, "kind": S, "description": S})},
    "trust_boundaries": SL,
    "sensitive_assets": SL,
    "focus_hints": SL,
})

ATTACK = obj({
    "findings": {"type": "array", "items": obj({
        "title": S,
        "vuln_class": S,
        "cwe": S,
        "file": S,
        "line_start": I,
        "line_end": I,
        "vulnerable_code": S,
        "attack_scenario": S,
        "exploit_payload": S,
        "preconditions": S,
        "confidence": enum("high", "medium", "low"),
    })},
})

ANALYSIS = obj({
    "risk_summary": S,
    "confirmed": {"type": "array", "items": obj({
        "id": S,
        "title": S,
        "cwe": S,
        "owasp": S,
        "file": S,
        "line_start": I,
        "line_end": I,
        "severity": enum("critical", "high", "medium", "low", "info"),
        "cvss_vector": S,
        "cvss_score": N,
        "exploitability": S,
        "impact": S,
        "reasoning": S,
        "fix_guidance": S,
        "source_agents": SL,
    })},
    "rejected": {"type": "array", "items": obj({"title": S, "reason": S})},
})

FIX = obj({
    "fixes": {"type": "array", "items": obj({
        "finding_id": S,
        "also_fixes": SL,
        "explanation": S,
        "edits": {"type": "array", "items": obj({"file": S, "old": S, "new": S})},
        "new_dependencies": SL,
        "residual_risk": S,
    })},
    "unfixable": {"type": "array", "items": obj({"finding_id": S, "reason": S})},
})

VERIFY = obj({
    "overall": S,
    "results": {"type": "array", "items": obj({
        "finding_id": S,
        "status": enum("fixed", "partially_fixed", "not_fixed"),
        "bypass_attempt": S,
        "evidence": S,
    })},
    "regressions": {"type": "array", "items": obj({
        "file": S, "line": I, "severity": enum("critical", "high", "medium", "low"), "description": S,
    })},
})
