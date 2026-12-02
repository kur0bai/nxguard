"""NestJS specific rules."""
from __future__ import annotations

import re

from ..context import Project, SourceFile
from ..models import Finding, Severity
from ..utils import call_args, find_functions
from . import rule

_HTTP_DEC = re.compile(r"@(Get|Post|Put|Patch|Delete|All)\(")
_PUBLIC_MARK = re.compile(r"@(?:Public|SkipAuth|AllowAnonymous|NoAuth|IsPublic)\b")


def _main_files(project: Project) -> list[SourceFile]:
    return project.glob_files(r"(^|/)main\.(ts|js)$")


def _apps(project: Project) -> dict[str, SourceFile]:
    """Nest apps in the tree, keyed by app dir (the folder holding src/main.ts)."""
    cached = getattr(project, "_nest_apps", None)
    if cached is not None:
        return cached
    apps: dict[str, SourceFile] = {}
    for m in _main_files(project):
        d = m.rel.rsplit("/", 1)[0] if "/" in m.rel else ""
        d = "" if d == "src" else d[:-4] if d.endswith("/src") else d
        apps[d] = m
    project._nest_apps = apps  # type: ignore[attr-defined]
    return apps


def _owner(project: Project, rel: str) -> str | None:
    """App dir that owns a file (longest matching prefix), or None if no app contains it."""
    best = None
    for d in _apps(project):
        if d == "" or rel.startswith(d + "/"):
            if best is None or len(d) > len(best):
                best = d
    return best


def _app_files(project: Project, app_dir: str) -> list[SourceFile]:
    return [f for f in project.files if _owner(project, f.rel) == app_dir]


def _has_global_guard(project: Project, app_dir: str | None) -> bool:
    files = project.files if app_dir is None else _app_files(project, app_dir)
    return any("APP_GUARD" in f.code or "useGlobalGuards(" in f.code for f in files)


@rule("NST001", "nestjs")
def controller_without_guard(project: Project) -> list[Finding]:
    out = []
    unprotected_apps: dict[str | None, list[int]] = {}  # app -> [controllers, routes]
    for f in project.files:
        m = re.search(r"@Controller\(", f.code)
        if not m or _has_global_guard(project, _owner(project, f.rel)):
            continue
        funcs = [fn for fn in find_functions(f.code) if fn.start > m.start()]
        class_header = f.code[m.start(): funcs[0].start] if funcs else f.code[m.start():]
        class_guard = "@UseGuards(" in f.code[max(0, m.start() - 300): m.end() + 200] or bool(
            re.search(r"@UseGuards\(", class_header.split("class ")[0] if "class " in class_header else class_header)
        )
        if class_guard:
            continue
        prev_end = m.start()
        unguarded = []
        for fn in sorted(funcs, key=lambda x: x.start):
            decorators = f.code[prev_end: fn.start]
            prev_end = fn.body_start + len(fn.body)
            verb = _HTTP_DEC.search(decorators)
            if not verb or fn.name == "constructor":
                continue
            if "@UseGuards(" in decorators or _PUBLIC_MARK.search(decorators):
                continue
            unguarded.append((fn, verb.group(1)))
        mutating = [(fn, v) for fn, v in unguarded if v != "Get"]
        if not unguarded:
            continue
        app = _owner(project, f.rel)
        scope = project.files if app is None else _app_files(project, app)
        if not any("@UseGuards(" in g.code for g in scope):
            # The whole app has no guards: report once per app instead of once per route.
            counts = unprotected_apps.setdefault(app, [0, 0])
            counts[0] += 1
            counts[1] += len(unguarded)
            continue
        target = mutating or unguarded
        sev = Severity.HIGH if mutating else Severity.MEDIUM
        for fn, verb in target:
            out.append(f.finding(
                "NST001", "Controller route without a guard", sev, "low", fn.start,
                f"{verb.upper()} handler '{fn.name}' has no @UseGuards at class or method level and no global guard (APP_GUARD) was found.",
                "Register an authentication guard globally with APP_GUARD and opt routes out with a @Public() decorator, "
                "or apply @UseGuards(AuthGuard) to the controller. Ignore if the route is intentionally public.",
                "CWE-862", ["https://docs.nestjs.com/guards"],
            ))
    for app, (controllers, routes) in unprotected_apps.items():
        main = _apps(project).get(app) if app is not None else None
        target = main or next(f for f in project.files if "@Controller(" in f.code)
        out.append(target.finding(
            "NST001", "No authentication guard anywhere in the app", Severity.MEDIUM, "low", 0,
            f"{routes} route(s) across {controllers} controller(s) have no guard, and no @UseGuards or global APP_GUARD exists in this app. "
            "Every endpoint is reachable without authentication.",
            "If the API should be private, register an auth guard globally with APP_GUARD and mark public routes with a @Public() decorator. "
            "Ignore if authentication is handled by a gateway in front of this service.",
            "CWE-862", ["https://docs.nestjs.com/guards"],
        ))
    return out


@rule("NST002", "nestjs")
def no_global_validation(project: Project) -> list[Finding]:
    out = []
    for app_dir, main in _apps(project).items():
        files = _app_files(project, app_dir)
        if any("ValidationPipe" in f.code for f in files):
            continue
        if not any("@Body(" in f.code for f in files):
            continue  # no HTTP request bodies (e.g. a WebSocket or microservice app)
        out.append(main.finding(
            "NST002", "No ValidationPipe configured", Severity.MEDIUM, "medium", 0,
            "No ValidationPipe is registered in this app, so class-validator decorators on DTOs are never enforced "
            "and request bodies reach handlers unchecked.",
            "Add app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })) in main.ts.",
            "CWE-20", ["https://docs.nestjs.com/techniques/validation"],
        ))
    return out


@rule("NST003", "nestjs")
def validation_pipe_without_whitelist(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        for m in re.finditer(r"new\s+ValidationPipe\s*\(", f.code):
            args = call_args(f.code, m.end() - 1)
            if not re.search(r"whitelist\s*:\s*true", args):
                out.append(f.finding(
                    "NST003", "ValidationPipe allows unknown properties", Severity.LOW, "high", m.start(),
                    "Without whitelist: true, extra fields sent by the client (e.g. role, isAdmin) pass through to your services and ORM (mass assignment).",
                    "Set whitelist: true and forbidNonWhitelisted: true.", "CWE-915",
                ))
    return out


@rule("NST004", "nestjs")
def untyped_body(project: Project) -> list[Finding]:
    interfaces = {n for f in project.files for n in re.findall(r"\binterface\s+(\w+)", f.code)}
    out = []
    rx = re.compile(r"@(Body|Query|Param)\s*\([^)]*\)\s*\w+\s*:\s*(?P<t>[\w<>,\s\[\]{}|]+?)\s*[,)]")
    for f in project.files:
        if "@Controller" not in f.code:
            continue
        for m in rx.finditer(f.code):
            t = m.group("t").strip()
            if m.group(1) == "Param" and t in {"string", "number"}:
                continue
            if t in {"any", "object", "unknown"} or t.startswith(("Record<", "{")) or t in interfaces:
                out.append(f.finding(
                    "NST004", f"@{m.group(1)}() is not typed with a DTO class", Severity.MEDIUM, "high", m.start(),
                    f"Type '{t}' is erased at runtime, so ValidationPipe cannot validate this input.",
                    "Declare a class DTO with class-validator decorators and use it as the parameter type.", "CWE-20",
                ))
    return out


@rule("NST005", "nestjs")
def cors_config(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        for m in re.finditer(r"\.enableCors\s*\(", f.code):
            args = call_args(f.code, m.end() - 1).strip()
            creds = re.search(r"credentials\s*:\s*true", args)
            if not args:
                out.append(f.finding("NST005", "CORS enabled for every origin", Severity.MEDIUM, "high", m.start(),
                    "enableCors() with no options allows any website to call your API from a browser.",
                    "Pass an explicit origin allowlist.", "CWE-942"))
            elif re.search(r"origin\s*:\s*(?:true|['\"]\*['\"])", args):
                out.append(f.finding("NST005", "CORS allows any origin" + (" with credentials" if creds else ""),
                    Severity.HIGH if creds else Severity.LOW, "high", m.start(),
                    "A permissive origin" + (" combined with credentials lets any site act as your users." if creds else " exposes the API to every site."),
                    "Use an explicit list or a function that checks against an allowlist.", "CWE-942"))
        for m in re.finditer(r"NestFactory\.create\([^)]*cors\s*:\s*true", f.code):
            out.append(f.finding("NST005", "CORS enabled for every origin", Severity.MEDIUM, "high", m.start(),
                "{ cors: true } accepts requests from any origin.", "Call app.enableCors({ origin: [...] }) with an allowlist.", "CWE-942"))
    return out


@rule("NST006", "nestjs")
def missing_helmet(project: Project) -> list[Finding]:
    out = []
    for app_dir, main in _apps(project).items():
        if "helmet" in project.deps or "helmet" in main.code:
            continue
        out.append(main.finding(
            "NST006", "Security headers middleware (helmet) not used", Severity.LOW, "medium", 0,
            "No helmet usage found, so responses lack standard hardening headers.",
            "npm i helmet and call app.use(helmet()) in main.ts.", "CWE-693", ["https://docs.nestjs.com/security/helmet"],
        ))
    return out


@rule("NST007", "nestjs")
def raw_sql_in_services(project: Project) -> list[Finding]:
    out = []
    rx = re.compile(
        r"""(?:\.query|\.raw|\.where|\.andWhere|\.orWhere|\$queryRaw|\$executeRaw)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)"""
    )
    for f in project.files:
        if not re.search(r"@(?:Injectable|Controller)|Repository|PrismaClient|prisma", f.code):
            continue
        for m in rx.finditer(f.code):
            out.append(f.finding(
                "NST007", "SQL built by string interpolation", Severity.HIGH, "medium", m.start(),
                "Interpolating values into SQL lets input change the query's structure.",
                "Use bound parameters: where('u.name = :name', { name }), repository.query(sql, [value]), or Prisma's tagged $queryRaw.", "CWE-89",
            ))
    return out


@rule("NST008", "nestjs")
def swagger_in_production(project: Project) -> list[Finding]:
    out = []
    for f in _main_files(project):
        for m in re.finditer(r"SwaggerModule\.setup\s*\(", f.code):
            before = f.code[max(0, m.start() - 300): m.start()]
            if not re.search(r"NODE_ENV|isProd|production|process\.env", before):
                out.append(f.finding("NST008", "Swagger UI not restricted by environment", Severity.LOW, "low", m.start(),
                    "The API documentation endpoint is served unconditionally, which discloses every route and DTO in production.",
                    "Enable it only outside production or protect it with authentication.", "CWE-200"))
    return out


@rule("NST009", "nestjs")
def weak_jwt_secret(project: Project) -> list[Finding]:
    out = []
    weak = re.compile(r"(?i)^(secret|jwt_?secret|secretkey|changeme|password|123456|supersecret|mysecret|keyboard cat|dev|test|key)$")
    rx = re.compile(r"""\bsecret(?:OrKey)?\s*:\s*(['"`])(?P<v>[^'"`$]{1,40})\1""")
    for f in project.files:
        if not re.search(r"JwtModule|JwtStrategy|jsonwebtoken|jwtConstants|PassportStrategy", f.code):
            continue
        for m in rx.finditer(f.code):
            v = m.group("v")
            if len(v) < 8 or weak.match(v):
                out.append(f.finding("NST009", "Weak hardcoded JWT secret", Severity.HIGH, "high", m.start(),
                    "A short or guessable signing secret lets attackers forge tokens offline.",
                    "Load a long random secret (32+ bytes) from configuration and rotate the current one.", "CWE-798"))
    return out


@rule("NST010", "nestjs")
def no_rate_limiting(project: Project) -> list[Finding]:
    out = []
    for app_dir, main in _apps(project).items():
        if "@nestjs/throttler" in project.deps or any(
            re.search(r"ThrottlerModule|rate-?limit", f.code, re.I) for f in _app_files(project, app_dir)
        ):
            continue
        out.append(main.finding(
            "NST010", "No rate limiting found", Severity.LOW, "low", 0,
            "No throttler or rate-limit middleware detected; login and other sensitive routes can be brute-forced.",
            "Add @nestjs/throttler globally and apply stricter limits to authentication routes.", "CWE-770",
            ["https://docs.nestjs.com/security/rate-limiting"],
        ))
    return out


@rule("NST011", "nestjs")
def dto_privileged_fields(project: Project) -> list[Finding]:
    out = []
    cls = re.compile(r"class\s+(?P<n>\w*(?:Create|Register|Signup|SignUp|Update)\w*)\b")
    field = re.compile(r"^\s*(?:readonly\s+)?(?:role|roles|isAdmin|is_admin|isStaff|permissions)\??\s*[:!]", re.M)
    for f in project.files:
        if not f.rel.endswith((".dto.ts", ".dto.js")):
            continue
        for c in cls.finditer(f.code):
            m = field.search(f.code, c.end())
            if m:
                out.append(f.finding("NST011", "Client-controlled privileged field in DTO", Severity.MEDIUM, "low", m.start(),
                    f"{c.group('n')} lets the request set a role/permission field, which enables privilege escalation if it is saved as-is.",
                    "Remove the field from public DTOs and assign roles server-side, or restrict it to an admin-only DTO.", "CWE-915"))
    return out


@rule("NST012", "nestjs")
def typeorm_synchronize(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        for m in re.finditer(r"synchronize\s*:\s*true", f.code):
            out.append(f.finding("NST012", "TypeORM synchronize enabled", Severity.MEDIUM, "medium", m.start(),
                "Auto-sync can alter or drop tables at startup and must not run against production data.",
                "Use migrations, and set synchronize to false (or gate it on a development-only flag).", "CWE-1188"))
    return out


@rule("NST013", "nestjs")
def always_true_guard(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        if "CanActivate" not in f.code:
            continue
        for fn in find_functions(f.code):
            if fn.name == "canActivate" and re.fullmatch(r"\{\s*return\s+true\s*;?\s*\}", fn.body):
                out.append(f.finding("NST013", "Guard always allows access", Severity.HIGH, "high", fn.start,
                    "canActivate unconditionally returns true, so this guard protects nothing.",
                    "Implement the real check (verify token/session and roles) or remove the guard so it is not mistaken for protection.", "CWE-862"))
    return out
