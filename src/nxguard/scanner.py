from __future__ import annotations

import re
from pathlib import Path

from .context import load_project
from .models import Finding, Severity
from .rules import REGISTRY, load_all
from .validation import validate_findings

_INLINE_IGNORE = re.compile(r"nxguard-ignore(?::\s*([A-Z0-9,\s]+))?")


def _suppressed(project, f: Finding) -> bool:
    if f.rule_id in project.ignore_rules:
        return True
    sf = next((s for s in project.files if s.rel == f.file), None)
    if sf is None:
        return False
    lines = sf.raw.splitlines()
    for ln in (f.line - 1, f.line - 2):  # same line or the line above
        if 0 <= ln < len(lines):
            m = _INLINE_IGNORE.search(lines[ln])
            if m:
                ids = m.group(1)
                if not ids or f.rule_id in {i.strip() for i in ids.split(",")}:
                    return True
    return False


def scan(
    path: str | Path,
    min_severity: Severity = Severity.INFO,
    only: set[str] | None = None,
    extra_advisories: list[str | Path] | None = None,
) -> list[Finding]:
    load_all()
    project = load_project(path)
    project.validate()
    project.extra_advisories += [Path(p) for p in extra_advisories or []]
    findings: list[Finding] = []
    for rule_id, framework, fn in REGISTRY:
        if only and rule_id not in only:
            continue
        if framework == "nextjs" and not project.is_next:
            continue
        if framework == "nestjs" and not project.is_nest:
            continue
        findings.extend(fn(project))
    findings = validate_findings(project, findings)
    findings = [f for f in findings if f.severity >= min_severity and not _suppressed(project, f)]
    findings.sort(key=lambda f: (-int(f.severity), f.file, f.line, f.rule_id))
    return findings
