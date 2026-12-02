"""Next.js specific rules."""
from __future__ import annotations

import re

from ..context import Project
from ..models import Finding, Severity
from ..utils import call_args
from ..versions import check_next_version, load_advisories
from . import rule
from .common import HTTP_VERBS, entry_points

_PUBLIC_ACTION_NAME = re.compile(r"(?i)login|log-?in|sign-?in|sign-?up|authenticat|register|contact|subscribe|newsletter|forgot|reset|logout|sign-?out|verify")
_VALIDATION = re.compile(r"\b(?:parse|safeParse|parseAsync|validate|validateSync|assert|schema|z\.|yup|joi|valibot|zod|ajv)\b|\.parse\(")
_SIGNATURE = re.compile(r"(?i)constructEvent|signature|svix|hmac|timingSafeEqual|verify")
_SESSION_COOKIE = re.compile(r"(?i)session|token|auth|jwt|sid")


@rule("NXT001", "nextjs")
def server_action_missing_auth(project: Project) -> list[Finding]:
    out = []
    auth = project.auth_regex()
    for ep in entry_points(project):
        if ep.kind != "server-action":
            continue
        if ep.func.name in project.public_actions or _PUBLIC_ACTION_NAME.search(ep.func.name):
            continue
        if auth.search(ep.func.body):
            continue
        out.append(ep.file.finding(
            "NXT001", "Server Action without an authentication check", Severity.HIGH, "medium", ep.func.start,
            f"'{ep.func.name}' is an exported Server Action, which is a publicly callable POST endpoint, "
            "and no auth/session check was found in its body.",
            "Verify the session and the user's permission for this resource inside the action itself. "
            "Do not rely on middleware or on the UI hiding the button. "
            "Add custom helpers to auth_functions in .nxguard.toml, or list intentionally public actions in public_actions.",
            "CWE-862", ["https://nextjs.org/docs/app/guides/data-security"],
        ))
    return out


@rule("NXT002", "nextjs")
def server_action_missing_validation(project: Project) -> list[Finding]:
    out = []
    for ep in entry_points(project):
        if ep.kind != "server-action" or not ep.func.params.strip():
            continue
        if _VALIDATION.search(ep.func.body):
            continue
        out.append(ep.file.finding(
            "NXT002", "Server Action input is not validated", Severity.MEDIUM, "low", ep.func.start,
            f"'{ep.func.name}' takes arguments from the client but no schema validation was found. "
            "TypeScript types are erased at runtime, so the caller controls the real shape.",
            "Validate every argument with a schema library (zod, valibot, ...) before using it.",
            "CWE-20",
        ))
    return out


@rule("NXT003", "nextjs")
def route_handler_missing_auth(project: Project) -> list[Finding]:
    out = []
    auth = project.auth_regex()
    for ep in entry_points(project):
        if ep.kind != "route-handler":
            continue
        is_pages = "pages/api/" in ep.file.rel
        if not is_pages and ep.func.name not in HTTP_VERBS - {"GET", "HEAD", "OPTIONS"}:
            continue
        if "webhook" in ep.file.rel.lower() or auth.search(ep.func.body):
            continue
        out.append(ep.file.finding(
            "NXT003", "API route without an authentication check", Severity.MEDIUM, "low", ep.func.start,
            f"'{ep.func.name}' handles requests that may change state and no auth/session check was found.",
            "Authenticate and authorise inside the handler. Middleware alone is not a safe boundary "
            "(see CVE-2025-29927 and the 2026 middleware bypass advisories). Ignore if the endpoint is intentionally public.",
            "CWE-306",
        ))
    return out


@rule("NXT004", "nextjs")
def public_env_secrets(project: Project) -> list[Finding]:
    out: list[Finding] = []
    name_rx = re.compile(r"NEXT_PUBLIC_\w*(?:SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|SERVICE_ROLE)\w*")
    safe_rx = re.compile(r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|CLIENT_ID|APP_ID|MEASUREMENT")
    for p in project.env_files():
        if re.search(r"example|sample|template", p.name):
            continue
        rel = p.relative_to(project.root).as_posix()
        for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            m = name_rx.match(line.strip())
            if m and not safe_rx.search(m.group()) and "=" in line and line.split("=", 1)[1].strip():
                out.append(Finding(
                    "NXT004", "Secret exposed through NEXT_PUBLIC_ variable", Severity.HIGH, "medium", rel, i,
                    f"{m.group()} is inlined into the browser bundle at build time, so anyone can read it.",
                    "Drop the NEXT_PUBLIC_ prefix and read the value only in server code; rotate it if it was deployed.",
                    "CWE-200", ["https://nextjs.org/docs/app/guides/environment-variables"],
                ))
    for f in project.files:
        for m in name_rx.finditer(f.code):
            if not safe_rx.search(m.group()):
                out.append(f.finding(
                    "NXT004", "Secret exposed through NEXT_PUBLIC_ variable", Severity.HIGH, "medium", m.start(),
                    f"{m.group()} is referenced in code; NEXT_PUBLIC_ values ship to the browser.",
                    "Keep secrets in server-only variables and call them from Server Components, actions or route handlers.",
                    "CWE-200",
                ))
    return out


@rule("NXT005", "nextjs")
def dangerous_inner_html(project: Project) -> list[Finding]:
    out = []
    rx = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?P<v>[^}]+?)\s*\}\}")
    for f in project.files:
        for m in rx.finditer(f.code):
            v = m.group("v")
            if re.fullmatch(r"""(['"])[^'"$]*\1|`[^`$]*`""", v) or re.search(r"(?i)sanitize|purify|xss", v):
                continue
            if "JSON.stringify" in v:
                if "<" not in v:
                    out.append(f.finding(
                        "NXT005", "JSON in inline script is not escaped", Severity.LOW, "medium", m.start(),
                        "JSON.stringify output placed in HTML can break out of the script tag if any value contains '</script>'.",
                        "Escape '<' as \\u003c when serialising, e.g. JSON.stringify(data).replace(/</g, '\\\\u003c').",
                        "CWE-79",
                    ))
                continue
            from_request = re.search(r"searchParams|params|query|body|formData|req\.|request\.", v)
            out.append(f.finding(
                "NXT005", "Unsanitised dangerouslySetInnerHTML", Severity.HIGH if from_request else Severity.MEDIUM,
                "medium" if from_request else "low", m.start(),
                "Non-literal HTML is injected into the DOM, which leads to XSS if the value is attacker-influenced.",
                "Sanitise with DOMPurify (or sanitize-html on the server) immediately before rendering, or render as text.",
                "CWE-79",
            ))
    return out


@rule("NXT006", "nextjs")
def vulnerable_next_version(project: Project) -> list[Finding]:
    out = []
    advisories = load_advisories(project.extra_advisories)
    for rel_dir, pkg in sorted(project.packages.items()):
        spec = project._deps_of(pkg).get("next")
        if not spec:
            continue
        where = f"{rel_dir}/package.json" if rel_dir else "package.json"
        for hit in check_next_version(spec, advisories):
            note = f" Note: {hit['note']}" if hit["note"] else ""
            out.append(Finding(
                "NXT006", f"Next.js version affected by {hit['id']}", Severity.parse(hit["severity"]), hit["confidence"], where, 1,
                f"{hit['title']}. Declared next@{spec}; fixed in {hit['fixed']} for this release line. "
                f"Confirm the installed version in your lockfile, since ranges can resolve higher.{note}",
                f"Upgrade to {hit['fixed']} or later (and keep up with Next.js security releases; run `npm audit`).",
                "CWE-1395", [hit["url"]],
            ))
    return out


@rule("NXT007", "nextjs")
def next_config_issues(project: Project) -> list[Finding]:
    out = []
    configs = [f for f in project.files if re.fullmatch(r"next\.config\.(?:js|mjs|cjs|ts)", f.rel)]
    everything = "".join(f.code for f in configs + project.glob_files(r"(^|/)(src/)?middleware\.(ts|js)$"))
    for f in configs:
        checks = [
            (r"productionBrowserSourceMaps\s*:\s*true", Severity.MEDIUM, "Production source maps are public",
             "Your original source code is downloadable by anyone.", "Remove productionBrowserSourceMaps or upload maps privately to your error tracker.", "CWE-540"),
            (r"hostname\s*:\s*['\"]\*\*?['\"]", Severity.MEDIUM, "next/image allows any remote host",
             "A wildcard remotePattern lets anyone use your server as an image proxy (SSRF surface, bandwidth abuse).", "List the exact hostnames you need.", "CWE-918"),
            (r"allowedOrigins\s*:\s*\[[^\]]*['\"]\*", Severity.HIGH, "Server Actions accept any origin",
             "A wildcard in serverActions.allowedOrigins disables the origin check that protects actions from CSRF.", "List only your own domains.", "CWE-352"),
        ]
        for pattern, sev, title, msg, fix, cwe in checks:
            for m in re.finditer(pattern, f.code):
                out.append(f.finding("NXT007", title, sev, "high", m.start(), msg, fix, cwe))
        m = re.search(r"dangerouslyAllowSVG\s*:\s*true", f.code)
        if m and "contentSecurityPolicy" not in f.code:
            out.append(f.finding("NXT007", "SVG optimisation enabled without a CSP", Severity.MEDIUM, "high", m.start(),
                "Serving user-supplied SVGs from your origin can enable script execution.",
                "Set images.contentSecurityPolicy (e.g. \"script-src 'none'; sandbox;\") or keep SVG disabled.", "CWE-79"))
    if configs and not re.search(r"Content-Security-Policy|X-Frame-Options|Strict-Transport-Security|frame-ancestors", everything):
        out.append(configs[0].finding("NXT007", "No security headers configured", Severity.LOW, "medium", 0,
            "Neither next.config nor middleware sets CSP, HSTS or clickjacking protection.",
            "Add a headers() block in next.config (or set them in middleware) with at least CSP, HSTS, X-Content-Type-Options and frame-ancestors.", "CWE-693",
            ["https://nextjs.org/docs/app/guides/content-security-policy"]))
    return out


@rule("NXT008", "nextjs")
def insecure_cookies(project: Project) -> list[Finding]:
    out = []
    rx = re.compile(r"(?:cookies\(\)\)?|cookieStore|\bcookies|(?:response|res)\.cookies)\.set\s*\(|\bres\.cookie\s*\(")
    for f in project.files:
        for m in rx.finditer(f.code):
            args = call_args(f.code, m.end() - 1)
            if not _SESSION_COOKIE.search(args.split(",")[0]) and "httpOnly" not in args:
                continue
            if not re.search(r"httpOnly\s*:\s*true", args):
                out.append(f.finding("NXT008", "Session-like cookie without httpOnly", Severity.MEDIUM, "medium", m.start(),
                    "Without httpOnly, any XSS can read this cookie.", "Set httpOnly: true, secure: true and sameSite: 'lax' (or 'strict').", "CWE-1004"))
            elif not re.search(r"secure\s*:", args):
                out.append(f.finding("NXT008", "Session-like cookie without Secure flag", Severity.LOW, "low", m.start(),
                    "The cookie can be sent over plain HTTP.", "Set secure: true (at least in production).", "CWE-614"))
    return out


@rule("NXT009", "nextjs")
def cors_misconfig(project: Project) -> list[Finding]:
    out = []
    reflect = re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*(?:req|request)\.headers(?:\.get\(|\[)\s*['\"]origin", re.I)
    for f in project.files:
        if "Access-Control-Allow-Origin" not in f.code:
            continue
        m = reflect.search(f.code)
        if m and re.search(r"Access-Control-Allow-Credentials['\"]?\s*[:,]\s*['\"]?true", f.code, re.I):
            out.append(f.finding("NXT009", "CORS reflects any Origin with credentials", Severity.HIGH, "high", m.start(),
                "Every website can make credentialed requests and read the responses.", "Compare the Origin to an allowlist before echoing it.", "CWE-942"))
        elif m:
            out.append(f.finding("NXT009", "CORS reflects any Origin", Severity.MEDIUM, "medium", m.start(),
                "Reflecting the Origin header is equivalent to a wildcard but also works with credentials.", "Use an explicit allowlist.", "CWE-942"))
    return out


@rule("NXT010", "nextjs")
def jwt_misuse(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        for m in re.finditer(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", f.code, re.I):
            out.append(f.finding("NXT010", "JWT 'none' algorithm accepted", Severity.CRITICAL, "high", m.start(),
                "Tokens with no signature would be accepted.", "Pin an explicit algorithm such as HS256 or RS256.", "CWE-347"))
        for m in re.finditer(r"\b(?:jwt\.decode|decodeJwt|jwtDecode)\s*\(", f.code):
            if re.search(r"(?i)auth|session|middleware|route\.|api/|action", f.rel + f.code[max(0, m.start() - 200): m.start()]):
                out.append(f.finding("NXT010", "JWT decoded without verification", Severity.MEDIUM, "low", m.start(),
                    "decode() does not check the signature or expiry. If this result drives an authorisation decision, it can be forged.",
                    "Use jwt.verify / jwtVerify with the correct key and algorithm before trusting any claim.", "CWE-347"))
    return out


@rule("NXT011", "nextjs")
def webhook_without_signature(project: Project) -> list[Finding]:
    out = []
    for f in project.files:
        if re.search(r"(^|/)route\.(ts|js)$", f.rel) and "webhook" in f.rel.lower() and not _SIGNATURE.search(f.code):
            out.append(f.finding("NXT011", "Webhook handler does not verify a signature", Severity.HIGH, "medium", 0,
                "Anyone who finds the URL can forge events (payments, subscriptions, account changes).",
                "Verify the provider's signature over the raw body (e.g. stripe.webhooks.constructEvent) before acting.", "CWE-345"))
    return out


@rule("NXT012", "nextjs")
def client_imports_server_code(project: Project) -> list[Finding]:
    out = []
    rx = re.compile(r"""(?:from\s+|require\()\s*['"](@prisma/client|pg|mysql2?|mongoose|mongodb|fs|node:fs|child_process|bcrypt|drizzle-orm/[\w-]+)['"]""")
    for f in project.files:
        if not f.directive_client:
            continue
        for m in rx.finditer(f.code):
            out.append(f.finding("NXT012", "Client Component imports server-only code", Severity.MEDIUM, "medium", m.start(),
                f"'{m.group(1)}' is imported in a 'use client' file; it either breaks the build or pulls server logic and secrets toward the browser.",
                "Move data access into a Server Component or Server Action and mark server modules with `import 'server-only'`.", "CWE-200"))
    return out
