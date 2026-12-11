"""Lightweight finding validation through local JavaScript/TypeScript helpers."""
from __future__ import annotations

import posixpath
import re

from .context import Project, SourceFile
from .models import Finding
from .utils import (
    Func,
    REQUEST_SOURCES,
    call_args,
    find_functions,
    line_of,
    param_names,
    tainted_names,
    uses_tainted,
)

_IMPORTS = re.compile(r"""import\s+(?P<names>\{[^}]+\})\s+from\s+['"](?P<path>\.[^'"]+)['"]""")
_REDIRECT = re.compile(
    r"(?<![\w.])(?:redirect|permanentRedirect)\s*\(|"
    r"\b(?:NextResponse|Response)\.redirect\s*\(|\bres\.redirect\s*\("
)
_SSRF = re.compile(
    r"(?<![\w.])(?:fetch|got|axios(?:\.(?:get|post|put|patch|delete|request))?|"
    r"http\.get|https\.get|request)\s*\("
)
_EVAL = re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(")
_SQL_SINK = re.compile(
    r"\$(?:queryRawUnsafe|executeRawUnsafe|queryRaw|executeRaw)\s*\(|"
    r"(?:\.|\b)(?:query|raw)\s*\(|"
    r"\.(?:where|andWhere|orWhere|having|orderBy)\s*\("
)
_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?P<value>[^}]+?)\s*\}\}")
_SAFE_HTML = re.compile(
    r"\b(?P<name>DOMPurify\.sanitize|sanitizeHtml|sanitize-html|xss|"
    r"escapeHtml|escapeHTML|htmlEscape)\s*\("
)
_KNOWN_HTML_LIBRARY = {"DOMPurify.sanitize", "sanitizeHtml", "sanitize-html", "xss"}
_HTML_SAFE_VALUE = re.compile(r"\.replace\(\s*/\[\^|encodeURIComponent\(")
_SAFE_REDIRECT = re.compile(
    r"""(?is)^\s*\{\s*if\s*\(\s*!\s*(?P<value>\w+)\.startsWith\(\s*['"]\/['"]\s*\)\s*\|\|\s*"""
    r"""(?P=value)\.startsWith\(\s*['"]//['"]\s*\)\s*\)\s*return\s+['"][^'"]*['"]\s*;\s*"""
    r"""return\s+(?P=value)\s*;?\s*\}\s*$"""
)
_SAFE_VALUE = re.compile(
    r"\.replace\(\s*/\[\^|encodeURIComponent\(|\b(?:parseInt|parseFloat|Number)\s*\(|"
    r"\.safeParse\(|\b\w*[sS]chema\.parse\("
)
_SANITIZER_LIKE = re.compile(r"(?i)\b(?:sanitize|purify|escape|encode)\w*\s*\(")
_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")


class FindingValidator:
    def __init__(self, project: Project):
        self.files = {f.rel: f for f in project.files}
        self.functions = {f.rel: {fn.name: fn for fn in find_functions(f.code)} for f in project.files}
        self.imports = self._imports()

    def _imports(self) -> dict[tuple[str, str], tuple[str, str]]:
        resolved: dict[tuple[str, str], tuple[str, str]] = {}
        supported = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
        for source in self.files.values():
            for match in _IMPORTS.finditer(source.code):
                module = posixpath.normpath(posixpath.join(posixpath.dirname(source.rel), match.group("path")))
                candidates = [module + ext for ext in supported]
                candidates.extend(f"{module}/index{ext}" for ext in supported)
                target = next((name for name in candidates if name in self.files), None)
                if target is None:
                    continue
                for item in match.group("names")[1:-1].split(","):
                    parts = item.strip().split()
                    if parts:
                        imported = parts[0]
                        local = parts[-1]
                        if imported in self.functions[target]:
                            resolved[(source.rel, local)] = (target, imported)
        return resolved

    def _helper(self, file: str, name: str) -> tuple[str, str, Func] | None:
        if name in self.functions.get(file, {}):
            return file, name, self.functions[file][name]
        target = self.imports.get((file, name))
        if target:
            target_file, target_name = target
            return target_file, target_name, self.functions[target_file][target_name]
        return None

    def _helper_sanitizes(
        self, file: str, name: str, kind: str, seen: set[tuple[str, str]]
    ) -> bool:
        key = (file, name)
        if key in seen:
            return False
        helper = self._helper(file, name)
        if helper is None:
            return False
        helper_file, helper_name, fn = helper
        seen = seen | {key, (helper_file, helper_name)}
        body = fn.body
        if kind == "html" and self._returns_sanitized_html(body):
            return True
        if kind == "redirect" and _SAFE_REDIRECT.search(body):
            return True
        for name in self._returned_calls(body):
            if self._helper_sanitizes(helper_file, name, kind, seen):
                return True
        return False

    @staticmethod
    def _returned_calls(body: str) -> set[str]:
        assignments = {
            match.group(1): match.group(2)
            for match in re.finditer(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\(",
                body,
            )
        }
        returned = set()
        for match in re.finditer(r"\breturn\s+([^;]+)", body):
            expression = match.group(1).strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", expression):
                expression = assignments.get(expression, "")
            returned.update(call.group(1) for call in _CALL.finditer(expression))
        return returned

    @staticmethod
    def _returns_sanitized_html(body: str) -> bool:
        safe_call = re.compile(r"(?:DOMPurify\.sanitize|sanitizeHtml|sanitize-html|xss|"
                               r"escapeHtml|escapeHTML|htmlEscape)\s*\(")
        safe_assignments = {
            match.group(1)
            for match in re.finditer(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:"
                + safe_call.pattern + "|" + _HTML_SAFE_VALUE.pattern + ")",
                body,
            )
        }
        returns = [match.group(1).strip() for match in re.finditer(r"\breturn\s+([^;\n]+)", body)]
        return bool(returns) and all(
            safe_call.match(expression)
            or _HTML_SAFE_VALUE.match(expression)
            or expression in safe_assignments
            for expression in returns
        )

    def _sanitizes(
        self, file: str, expression: str, kind: str, body: str = "",
        before_line: int | None = None,
    ) -> tuple[bool, bool]:
        if kind == "html" and re.fullmatch(r"\s*[A-Za-z_$][\w$]*\s*", expression):
            name = expression.strip()
            assignments = {}
            for match in re.finditer(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)",
                body,
            ):
                if before_line is None or line_of(body, match.start()) <= before_line:
                    assignments[match.group(1)] = match.group(2).strip()
            seen = set()
            while name in assignments and name not in seen:
                seen.add(name)
                expression = assignments[name]
                if _SAFE_HTML.search(expression):
                    return True, False
                name = expression.strip()
                if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                    break
        if kind == "html":
            sanitizer = _SAFE_HTML.search(expression)
            if sanitizer:
                name = sanitizer.group("name")
                helper_name = name.rsplit(".", 1)[-1]
                helper = self._helper(file, helper_name) if "." not in name else None
                if helper:
                    if self._helper_sanitizes(file, helper_name, kind, set()):
                        return True, False
                elif name in _KNOWN_HTML_LIBRARY:
                    return True, False
                else:
                    return False, True
        if kind == "html" and _HTML_SAFE_VALUE.search(expression):
            return True, False
        if kind in {"redirect", "sql"} and _SAFE_VALUE.search(expression):
            return True, False
        unresolved = False
        for call in _CALL.finditer(expression):
            name = call.group(1)
            if self._helper_sanitizes(file, name, kind, set()):
                return True, False
            if _SANITIZER_LIKE.match(expression[call.start():]) and self._helper(file, name) is None:
                unresolved = True
        return False, unresolved

    def _expression_has_source(
        self, file: str, fn: Func, expression: str, seen: set[tuple[str, str]]
    ) -> bool:
        if REQUEST_SOURCES.search(expression):
            return True
        tainted = tainted_names(fn.body, set())
        if uses_tainted(expression, tainted):
            return True
        if re.search(r"@(?:Body|Query|Param|Headers|Req|Request)\b", fn.params):
            if uses_tainted(expression, param_names(fn.params)):
                return True
        for assignment in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)",
            fn.body,
        ):
            name, value = assignment.group(1), assignment.group(2)
            key = (file, name)
            if key not in seen and re.search(rf"\b{re.escape(name)}\b", expression):
                if self._expression_has_source(file, fn, value, seen | {key}):
                    return True
        for call in _CALL.finditer(expression):
            helper = self._helper(file, call.group(1))
            if helper:
                helper_file, helper_name, helper_fn = helper
                key = (helper_file, helper_name)
                if key not in seen and self._function_returns_source(helper_file, helper_fn, seen | {key}):
                    return True
        return False

    def _function_returns_source(self, file: str, fn: Func, seen: set[tuple[str, str]]) -> bool:
        tainted = tainted_names(fn.body, set())
        for returned in re.finditer(r"\breturn\s+([^;\n]+)", fn.body):
            expression = returned.group(1)
            if REQUEST_SOURCES.search(expression) or uses_tainted(expression, tainted):
                return True
            if self._expression_has_source(file, fn, expression, seen):
                return True
        return False

    def _function_at(self, source: SourceFile, line: int) -> Func | None:
        funcs = find_functions(source.code)
        candidates = [
            fn for fn in funcs
            if line_of(source.code, fn.start) <= line <= line_of(source.code, fn.body_start + len(fn.body) - 1)
        ]
        return min(candidates, key=lambda fn: len(fn.body)) if candidates else None

    def _sink_expression(
        self, finding: Finding, source: SourceFile, fn: Func
    ) -> tuple[str, str] | None:
        if finding.rule_id == "TNT001":
            matches = list(_SSRF.finditer(fn.body))
            if matches:
                match = min(matches, key=lambda m: abs(line_of(source.code, fn.body_start + m.start()) - finding.line))
                return "ssrf", call_args(fn.body, match.end() - 1)
        if finding.rule_id == "TNT002":
            matches = list(_REDIRECT.finditer(fn.body))
            if not matches:
                return None
            match = min(matches, key=lambda m: abs(line_of(source.code, fn.body_start + m.start()) - finding.line))
            return "redirect", call_args(fn.body, match.end() - 1)
        if finding.rule_id == "TNT006":
            matches = list(_EVAL.finditer(fn.body))
            if matches:
                match = min(matches, key=lambda m: abs(line_of(source.code, fn.body_start + m.start()) - finding.line))
                return "eval", call_args(fn.body, match.end() - 1)
        if finding.rule_id == "TNT003":
            matches = list(_SQL_SINK.finditer(fn.body))
            if matches:
                match = min(matches, key=lambda m: abs(line_of(source.code, fn.body_start + m.start()) - finding.line))
                return "sql", call_args(fn.body, match.end() - 1)
        if finding.rule_id == "NXT005":
            matches = list(_HTML.finditer(source.code))
            match = min(
                matches,
                key=lambda m: abs(line_of(source.code, m.start()) - finding.line),
                default=None,
            )
            if match:
                return "html", match.group("value")
        return None

    def validate(self, findings: list[Finding]) -> list[Finding]:
        output: list[Finding] = []
        for finding in findings:
            source = self.files.get(finding.file)
            fn = self._function_at(source, finding.line) if source else None
            evidence = self._sink_expression(finding, source, fn) if source and fn else None
            if evidence:
                kind, expression = evidence
                sanitized, unresolved = self._sanitizes(
                    source.rel,
                    expression,
                    kind,
                    fn.body,
                    finding.line - line_of(source.code, fn.body_start) + 1,
                )
                if sanitized:
                    continue
                if unresolved:
                    finding.confidence = "medium"
                elif kind in {"ssrf", "redirect"}:
                    has_helper = bool(_CALL.search(expression))
                    has_lookup = bool(re.search(r"\b[A-Z][A-Z0-9_]*\s*\[", expression))
                    if has_helper or has_lookup:
                        finding.confidence = "medium"
                    else:
                        finding.confidence = "high" if REQUEST_SOURCES.search(expression) else (
                            "medium"
                            if self._expression_has_source(source.rel, fn, expression, set())
                            else "low"
                        )
                elif kind in {"html", "eval", "sql"}:
                    finding.confidence = "high" if self._expression_has_source(source.rel, fn, expression, set()) else "low"
            elif finding.rule_id in {"TNT003", "TNT004", "TNT005", "TNT006"} and fn:
                explicit_source = bool(REQUEST_SOURCES.search(fn.body))
                if finding.rule_id == "TNT006" and not explicit_source:
                    finding.confidence = "low"
                elif finding.rule_id == "TNT003" and not explicit_source:
                    finding.confidence = "low"
                elif explicit_source:
                    finding.confidence = "high"
            output.append(finding)
        return output


def validate_findings(project: Project, findings: list[Finding]) -> list[Finding]:
    """Filter verified sanitized flows and adjust confidence using source evidence."""
    return FindingValidator(project).validate(findings)
