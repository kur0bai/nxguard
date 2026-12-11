from __future__ import annotations

import json

from colorama import Fore

from . import __version__
from .models import Finding, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m", Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"


def to_text(findings: list[Finding], color: bool = True) -> str:
    if not findings:
        return "No findings.\n"
    out = []
    for f in findings:
        status_tag = "[NEEDS VERIFICATION] " if f.status == "needs-verification" else (
            "[SUPPRESSED] " if f.status == "suppressed" else ""
        )
        tag = f"{status_tag}[{f.severity.name}]"
        if color:
            tag = f"{_COLORS[f.severity]}{tag}{_RESET}"
        out.append(f"{tag} {f.rule_id} {f.title}  (confidence: {f.confidence})")
        out.append(f"  {f.file}:{f.line}")
        if f.snippet:
            out.append(f"    > {f.snippet}")
        out.append(f"  {f.message}")
        out.append(f"  Fix: {f.remediation}")
        if f.ai_verdict:
            out.append(f"\n")
            out.append(f"{Fore.CYAN}[+] AI review ({f.ai_verdict.replace('_', ' ')}): {Fore.WHITE}{f.ai_analysis}")
            out.append(f"\n")
            out.append(f"{Fore.GREEN}[+] AI suggestion: {Fore.WHITE}{f.ai_recommendation}")
        if f.cwe:
            out.append(f"  {f.cwe}")
        out.append("")
    active = [f for f in findings if f.status == "active"]
    counts = {s: sum(1 for f in active if f.severity == s) for s in Severity}
    summary = ", ".join(f"{n} {s.name.lower()}" for s, n in sorted(counts.items(), reverse=True) if n)
    out.append(f"{len(active)} active findings: {summary}")
    for status, label in (("needs-verification", "need verification"), ("suppressed", "suppressed")):
        count = sum(1 for f in findings if f.status == status)
        if count:
            out.append(f"{count} {label}")
    return "\n".join(out) + "\n"


def to_json(findings: list[Finding]) -> str:
    return json.dumps({"tool": "nxguard", "version": __version__, "findings": [f.to_dict() for f in findings]}, indent=2)


_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}


def to_sarif(findings: list[Finding]) -> str:
    rules = {}
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title},
            "help": {"text": f.remediation},
            "properties": {"tags": [f.cwe] if f.cwe else []},
        })
    results = []
    for f in findings:
        result = {
            "ruleId": f.rule_id, "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.remediation}"},
            "properties": {"confidence": f.confidence, "status": f.status},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file}, "region": {"startLine": f.line},
            }}],
        }
        if f.status in {"needs-verification", "suppressed"}:
            result["level"] = "note"
        if f.status == "suppressed":
            result["suppressions"] = [{
                "kind": "external",
                "justification": f.ai_analysis or "Classified as a likely false positive by AI review.",
            }]
        if f.ai_verdict:
            result["properties"]["aiReview"] = {
                "verdict": f.ai_verdict,
                "analysis": f.ai_analysis,
                "recommendation": f.ai_recommendation,
            }
        results.append(result)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "nxguard", "version": __version__, "rules": list(rules.values())}}, "results": results}],
    }
    return json.dumps(doc, indent=2)
