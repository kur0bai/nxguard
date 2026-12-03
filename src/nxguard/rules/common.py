"""Framework-agnostic rules: hardcoded secrets and request-input-to-sink (taint) checks."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..context import Project, SourceFile
from ..models import Finding, Severity
from ..utils import Func, call_args, find_functions, param_names, tainted_names, uses_tainted
from . import rule

HTTP_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# ---------------------------------------------------------------- secrets

_SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]
_GENERIC_SECRET = re.compile(
    r"""(?ix)\b(?:[\w]*(?:secret|passw(?:or)?d|api[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token))\s*[:=]\s*
        (?P<q>['"`])(?P<val>[^'"`\s$]{8,})(?P=q)"""
)
_DUMMY_VALUES = {"password", "passw0rd", "secret", "passwd", "token", "apikey", "api_key", "changeit", "12345678"}
_PLACEHOLDER = re.compile(r"(?i)(your[_-]|xxx|example|changeme|placeholder|<|test|dummy|\*{3,}|todo)")


@rule("COM001", "common")
def hardcoded_secrets(project: Project) -> list[Finding]:
    out: list[Finding] = []
    for f in project.files:
        if re.search(r"(^|/)(__tests__|tests?|fixtures?)/|\.(spec|test)\.", f.rel):
            continue
        for label, rx in _SECRET_PATTERNS:
            for m in rx.finditer(f.code):
                out.append(f.finding(
                    "COM001", "Hardcoded secret", Severity.HIGH, "high", m.start(),
                    f"{label} committed in source.",
                    "Remove it, rotate the credential, and load it from an environment variable or secret manager.",
                    "CWE-798",
                ))
        for m in _GENERIC_SECRET.finditer(f.code):
            val = m.group("val")
            # placeholders, and dummy values that just repeat the key word (password: 'password')
            if _PLACEHOLDER.search(val) or val.lower() in _DUMMY_VALUES:
                continue
            out.append(f.finding(
                "COM001", "Hardcoded secret", Severity.MEDIUM, "medium", m.start(),
                "A credential-like value is assigned from a string literal.",
                "Load secrets from environment variables or a secret manager, and rotate this one if it is real.",
                "CWE-798",
            ))
    return out


@rule("COM002", "common")
def committed_env_files(project: Project) -> list[Finding]:
    gi = project.root / ".gitignore"
    ignored = gi.read_text(errors="replace") if gi.is_file() else ""
    out: list[Finding] = []
    for p in project.env_files():
        if re.search(r"example|sample|template", p.name):
            continue
        rel = p.relative_to(project.root).as_posix()
        if re.search(rf"(^|\n)\s*/?(\*\*/)?(\.env\*?|\.env\.\*|{re.escape(p.name)})\s*(\n|$)", ignored):
            continue
        try:
            has_values = any(
                "=" in ln and not ln.lstrip().startswith("#") and ln.split("=", 1)[1].strip()
                for ln in p.read_text(errors="replace").splitlines()
            )
        except OSError:
            continue
        if has_values:
            out.append(Finding(
                "COM002", "Environment file not git-ignored", Severity.MEDIUM, "medium", rel, 1,
                f"{p.name} contains values and is not listed in .gitignore, so it may be committed.",
                "Add it to .gitignore, rotate any secrets it held, and commit only a .env.example.",
                "CWE-540",
            ))
    return out


# ---------------------------------------------------------------- taint

@dataclass
class EntryPoint:
    file: SourceFile
    func: Func
    kind: str  # "server-action" | "route-handler" | "nest-handler"
    tainted: set[str]


def _nest_seeds(params: str) -> set[str]:
    return set(re.findall(r"@(?:Body|Query|Param|Headers|Req|Request)\([^)]*\)\s*(\w+)", params))


def entry_points(project: Project) -> list[EntryPoint]:
    cached = getattr(project, "_entry_points", None)
    if cached is not None:
        return cached
    eps: list[EntryPoint] = []
    for f in project.files:
        funcs = find_functions(f.code)
        is_route = bool(re.search(r"(^|/)route\.(ts|js)$", f.rel))
        is_pages_api = bool(re.search(r"(^|/)pages/api/", f.rel))
        is_controller = "@Controller" in f.code
        for fn in funcs:
            inline_action = bool(re.match(r"\{\s*['\"]use server['\"]", fn.body))
            if f.directive_server and fn.exported or inline_action:
                eps.append(EntryPoint(f, fn, "server-action", param_names(fn.params)))
            elif is_route and fn.exported and fn.name in HTTP_VERBS:
                eps.append(EntryPoint(f, fn, "route-handler", param_names(fn.params)))
            elif is_pages_api and fn.exported:
                eps.append(EntryPoint(f, fn, "route-handler", param_names(fn.params)))
            elif is_controller:
                seeds = _nest_seeds(fn.params)
                if seeds:
                    eps.append(EntryPoint(f, fn, "nest-handler", seeds))
    project._entry_points = eps  # type: ignore[attr-defined]
    return eps


def _first_arg(args: str) -> str:
    depth = 0
    for i, ch in enumerate(args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i]
    return args


def _sink_calls(ep: EntryPoint, call_rx: re.Pattern):
    body = ep.func.body
    for m in call_rx.finditer(body):
        open_paren = m.end() - 1
        yield ep.func.body_start + m.start(), _first_arg(call_args(body, open_paren)), call_args(body, open_paren)


_FETCH = re.compile(r"(?<![\w.])(?:fetch|got|axios(?:\.(?:get|post|put|patch|delete|request))?|http\.get|https\.get|request)\s*\(")
_REDIRECT = re.compile(r"(?<![\w.])(?:redirect|permanentRedirect)\s*\(|\b(?:NextResponse|Response)\.redirect\s*\(|\bres\.redirect\s*\(")
_RAW_UNSAFE = re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(")
_RAW_SAFE_CALLED = re.compile(r"\$(?:queryRaw|executeRaw)\s*\(")
_QUERY = re.compile(r"(?:\.|\b)(?:query|raw)\s*\(")
_QB_WHERE = re.compile(r"\.(?:where|andWhere|orWhere|having|orderBy)\s*\(")
_EXEC = re.compile(r"(?<![\w.])(?:exec|execSync)\s*\(|\bchild_process\.(?:exec|execSync)\s*\(")
_SPAWN_SHELL = re.compile(r"(?<![\w.])(?:spawn|spawnSync)\s*\(")
_FS = re.compile(r"\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile|readdir|rm)\s*\(")
_EVAL = re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(")

_CONST_HOST = re.compile(r"""\s*[`'"]https?://[^/$`'"{]+(?:[/`'"])""")
_INTERPOLATED = re.compile(r"\$\{|\+")


def _mk(ep, rule_id, title, sev, conf, offset, msg, fix, cwe):
    return ep.file.finding(rule_id, title, sev, conf, offset, msg, fix, cwe)


def _taint_scan(project: Project) -> list[Finding]:
    out: list[Finding] = []
    for ep in entry_points(project):
        tainted = tainted_names(ep.func.body, ep.tainted)
        where = f"in {ep.kind.replace('-', ' ')} '{ep.func.name}'"

        for off, arg, _ in _sink_calls(ep, _FETCH):
            if uses_tainted(arg, tainted) and not _CONST_HOST.match(arg):
                out.append(_mk(ep, "TNT001", "Server-side request forgery (SSRF)", Severity.HIGH, "medium", off,
                    f"Request input flows into an outbound HTTP request {where}.",
                    "Validate against an allowlist of hosts, resolve and block private/link-local IPs, and never fetch raw user URLs.",
                    "CWE-918"))

        for off, arg, _ in _sink_calls(ep, _REDIRECT):
            if uses_tainted(arg, tainted) and not re.match(r"\s*[`'\"]/(?!/)", arg):
                out.append(_mk(ep, "TNT002", "Open redirect", Severity.MEDIUM, "medium", off,
                    f"Request input controls a redirect target {where}.",
                    "Only redirect to relative paths you construct, or check the destination against an allowlist.",
                    "CWE-601"))

        for off, arg, _ in _sink_calls(ep, _RAW_UNSAFE):
            sev, conf = (Severity.CRITICAL, "high") if uses_tainted(arg, tainted) else (Severity.HIGH, "medium")
            out.append(_mk(ep, "TNT003", "SQL injection via unsafe raw query", sev, conf, off,
                f"Prisma *Unsafe raw query is used {where}.",
                "Use tagged-template $queryRaw`...${value}` or Prisma.sql so values are parameterised.", "CWE-89"))
        for off, arg, _ in _sink_calls(ep, _RAW_SAFE_CALLED):
            if _INTERPOLATED.search(arg) and uses_tainted(arg, tainted):
                out.append(_mk(ep, "TNT003", "SQL injection via string-built raw query", Severity.CRITICAL, "high", off,
                    f"$queryRaw is called as a function with an interpolated string {where}; this is not parameterised.",
                    "Call it as a tagged template: $queryRaw`SELECT ... ${value}`.", "CWE-89"))
        for pat in (_QUERY, _QB_WHERE):
            for off, arg, _ in _sink_calls(ep, pat):
                if _INTERPOLATED.search(arg) and uses_tainted(arg, tainted):
                    out.append(_mk(ep, "TNT003", "SQL injection via string-built query", Severity.CRITICAL, "high", off,
                        f"A query string is built from request input {where}.",
                        "Use bound parameters (e.g. where('name = :name', { name })) instead of interpolation.", "CWE-89"))

        for off, arg, _ in _sink_calls(ep, _EXEC):
            if uses_tainted(arg, tainted):
                out.append(_mk(ep, "TNT004", "OS command injection", Severity.CRITICAL, "high", off,
                    f"Request input reaches a shell command {where}.",
                    "Use execFile/spawn with an argument array and no shell, and validate input against a strict pattern.", "CWE-78"))
        for off, arg, full in _sink_calls(ep, _SPAWN_SHELL):
            if re.search(r"shell\s*:\s*true", full) and uses_tainted(full, tainted):
                out.append(_mk(ep, "TNT004", "OS command injection", Severity.CRITICAL, "high", off,
                    f"spawn runs with shell:true and request input {where}.",
                    "Remove shell:true and pass arguments as an array.", "CWE-78"))

        guarded = bool(re.search(r"\.startsWith\(|basename\(|\.includes\(\s*['\"]\.\.", ep.func.body))
        for off, arg, _ in _sink_calls(ep, _FS):
            if uses_tainted(arg, tainted):
                out.append(_mk(ep, "TNT005", "Path traversal", Severity.HIGH, "low" if guarded else "medium", off,
                    f"Request input is used in a filesystem path {where}.",
                    "Resolve the path and verify it stays inside an allowed base directory; prefer opaque IDs over file names.", "CWE-22"))

        for off, arg, _ in _sink_calls(ep, _EVAL):
            sev = Severity.CRITICAL if uses_tainted(arg, tainted) else Severity.MEDIUM
            out.append(_mk(ep, "TNT006", "Dynamic code evaluation", sev, "high", off,
                f"eval/new Function is used {where}.", "Remove dynamic evaluation; parse data with JSON.parse or a safe interpreter.", "CWE-95"))
    return out


def _only(rule_id: str):
    def fn(project: Project) -> list[Finding]:
        cache = getattr(project, "_taint", None)
        if cache is None:
            cache = project._taint = _taint_scan(project)  # type: ignore[attr-defined]
        return [f for f in cache if f.rule_id == rule_id]

    return fn


for _rid in ("TNT001", "TNT002", "TNT003", "TNT004", "TNT005", "TNT006"):
    rule(_rid, "common")(_only(_rid))
