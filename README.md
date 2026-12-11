# nxguard

<div align="center">
<img src="logo.png" alt="Logo" width="200" align="center" />
</div>

An open-source security auditor built specifically for **Next.js** (App Router and Pages Router) and **NestJS** projects. It does not try to be a general-purpose scanner like Semgrep. It encodes the framework-specific mistakes that generic rule sets tend to miss: unauthenticated Server Actions, `NEXT_PUBLIC_` secrets, Nest controllers with no guard, `ValidationPipe` without `whitelist`, and so on.

Python 3.11+ with Colorama for cross-platform terminal colors.

```
pip install -e .
nxguard path/to/project
```

Omitting the path scans the current working directory (`nxguard`). Before running rules, nxguard checks that the directory contains a detectable Next.js or NestJS project; otherwise it reports an unsupported-project error rather than emitting unrelated findings.

## What it checks

| ID | Framework | Finding |
|----|-----------|---------|
| NXT001 | Next.js | Server Action with no auth/session check (publicly callable POST endpoint) |
| NXT002 | Next.js | Server Action input never validated with a schema |
| NXT003 | Next.js | Mutating API route / `pages/api` handler with no auth check |
| NXT004 | Next.js | Secret exposed via a `NEXT_PUBLIC_` variable (env files and code) |
| NXT005 | Next.js | `dangerouslySetInnerHTML` with unsanitised or unescaped content |
| NXT006 | Next.js | `next` version affected by a known advisory (including critical releases) |
| NXT007 | Next.js | `next.config` issues: public source maps, wildcard image hosts, `allowedOrigins: ['*']`, SVG without CSP, no security headers |
| NXT008 | Next.js | Session-like cookie without `httpOnly` / `secure` |
| NXT009 | Next.js | CORS that reflects any `Origin` (worse with credentials) |
| NXT010 | Next.js | JWT `none` algorithm, or `jwt.decode` used where `verify` is needed |
| NXT011 | Next.js | Webhook route that never verifies a signature |
| NXT012 | Next.js | `'use client'` file importing server-only code (Prisma, `fs`, `pg`, ...) |
| NST001 | NestJS | No guard anywhere in the app, or individual routes missing one while others have it |
| NST002 | NestJS | No `ValidationPipe` registered, so DTO decorators are never enforced |
| NST003 | NestJS | `ValidationPipe` without `whitelist: true` (mass assignment) |
| NST004 | NestJS | `@Body()`/`@Query()` typed as `any`, `Record`, or an interface instead of a DTO class |
| NST005 | NestJS | `enableCors()` for every origin, or any origin with credentials |
| NST006 | NestJS | `helmet` not used |
| NST007 | NestJS | SQL built with string interpolation in services and repositories |
| NST008 | NestJS | Swagger UI served without an environment check |
| NST009 | NestJS | Short or guessable hardcoded JWT secret |
| NST010 | NestJS | No rate limiting (`@nestjs/throttler`) |
| NST011 | NestJS | Create/update DTO that lets the client set `role`, `isAdmin`, `permissions` |
| NST012 | NestJS | TypeORM `synchronize: true` |
| NST013 | NestJS | Guard whose `canActivate` always returns `true` |
| TNT001-006 | both | Request input reaching SSRF, open redirect, SQL injection, command injection, path traversal, `eval` sinks |
| COM001 | both | Hardcoded secrets (cloud keys, tokens, credential-like literals) |
| COM002 | both | `.env*` file with values that is not in `.gitignore` |

Taint rules (`TNT*`) only start from real entry points: Server Actions, route handlers, `pages/api` handlers and Nest controller parameters (`@Body`, `@Query`, `@Param`, ...). Values passed through character-stripping `replace`, `encodeURIComponent`, numeric coercion or schema parsing are treated as sanitised. A post-rule validation pass also follows same-file and relative-import helpers for redirect and HTML sinks, suppressing a finding only when its implementation shows a relevant sanitizer or relative-path check. Confidence is raised when a source-to-sink flow is visible and lowered when a dangerous pattern has no visible user-controlled origin.

## Usage

```bash
nxguard .                              # text report
nxguard . -f json -o report.json       # machine readable
nxguard . -f sarif -o nxguard.sarif  # GitHub code scanning
nxguard . -s medium                    # only medium and above
nxguard . --only NXT001,NST001         # run selected rules
nxguard . --fail-on high               # exit 1 for CI gates
nxguard . -ai groq                     # AI-assisted triage (requires GROQ_API_KEY)
nxguard . -ai ollama --ai-model qwen2.5 # AI-assisted triage using local Ollama
nxguard . -ai ollama --show-fp         # include AI-classified likely false positives
```

Interactive terminal audits show a progress spinner; status is written to stderr so JSON and SARIF output remain usable. Use `--no-color` to disable terminal colors.

AI review is opt-in. It sends findings plus imports and relevant source context (including the containing function when practical) to the selected provider in batches. Set `GROQ_API_KEY` for Groq; Ollama uses `http://localhost:11434` by default, configurable with `OLLAMA_HOST`, and supports an optional `OLLAMA_API_KEY`. Use `--ai-model` or `NXGUARD_AI_MODEL` to select a model. Likely false positives are omitted from reports by default after AI review; pass `--show-fp` to include them. Inconclusive reviews and advisories without a confirmed lockfile version are marked `needs-verification` and do not count toward active-risk totals or `--fail-on`. AI is probabilistic; verify its conclusions. Do not enable it for proprietary code unless you are comfortable sending that source context to the configured service.

Monorepos are supported: every `package.json` in the tree is read, and NestJS checks (global guards, pipes, helmet, throttling) are evaluated per app, so a guard in one app does not hide a missing guard in another.

### Configuration

Create `.nxguard.toml` in the project root:

```toml
# Your own auth helpers, so NXT001/NXT003 recognise them
auth_functions = ["requireAdmin", "getTenantSession"]
# Server Actions that are intentionally public
public_actions = ["submitContactForm"]
# Rules to disable for the whole project
ignore_rules = ["NST010"]
```

### Suppressing a single finding

```ts
// nxguard-ignore: NXT005
<div dangerouslySetInnerHTML={{ __html: trustedHtml }} />
```

The comment can sit on the same line or the line above. Omit the rule ids to suppress every rule on that line.

### GitHub Actions

The repository workflow runs the test matrix plus a security/refactoring job on pushes and pull requests. The latter uses Ruff for inline lint and safe-fix suggestions, Bandit for Python security findings, and pip-audit for installed dependency vulnerabilities. Bandit and pip-audit reports are saved as a workflow artifact; Ruff findings are advisory so existing code can be improved without blocking the security checks.

```yaml
- run: pip install nxguard   # or: pip install -e . from a checkout
- run: nxguard . -f sarif -o nxguard.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: nxguard.sarif }
```

## How accurate is it?

It is a static, heuristic analyser. It reads source with comment stripping, brace matching and a small taint tracker, not a full TypeScript parser or type checker. In practice that means:

- Each finding carries a **confidence** (`high` / `medium` / `low`). Treat `low` as "worth a look", not as a verdict.
- It can miss flows that cross files, are built dynamically, or go through helper wrappers it does not know about. Declare your helpers in `.nxguard.toml`.
- Auth detection is name based. An action protected by a wrapper such as `authedAction(...)` or `next-safe-action` is not flagged, but a custom check under an unrecognised name will be, until you list it.

It was checked against the fixtures in `tests/fixtures` and against real open-source projects (the Next.js learn dashboard, `vercel/platforms`, and the official NestJS samples). That process found and fixed false positives (login actions, placeholder passwords, test files, sanitised redirects, per-app guards in monorepos). Expect to tune it on your own codebase.

### Advisory data

`NXT006` ships a small, hand-verified seed list in `src/nxguard/data/advisories.json`. Next.js publishes many advisories each year, so this is a quick signal and **not** a replacement for `npm audit` or OSV. It uses `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` when it can identify a resolved version; without one, version hits are marked `needs-verification`. Advisory-specific conditions (such as Image Optimization, the App Router, Edge Runtime, or Windows hosting) are surfaced when project evidence is missing.

You can extend it with your own research, no code needed:

```bash
nxguard --validate-advisories my-advisories.json
nxguard --check-version 15.5.7 --advisories my-advisories.json
nxguard . --advisories my-advisories.json     # or advisories = [...] in .nxguard.toml
```

See [docs/ADDING_ADVISORIES.md](docs/ADDING_ADVISORIES.md) for how to research an advisory, map it into the database, and turn it into a detection rule.

## Development

```bash
pip install -e '.[dev]'
pytest
```

Adding a rule: write a function in `src/nxguard/rules/nextjs.py` or `nestjs.py` that takes a `Project` and returns `Finding`s, and register it with `@rule("ID", "nextjs")`. Add a vulnerable case to `tests/fixtures` and an assertion in `tests/test_rules.py`.

## Roadmap

- Real parsing with tree-sitter for cross-file data flow
- Lockfile resolution and an OSV lookup for `NXT006`
- Middleware matcher analysis (routes excluded from auth)
- Autofix suggestions and a `--baseline` file for incremental adoption
- More rules: Server Action closures capturing secrets, `next-auth` misconfiguration, GraphQL depth limits in Nest

## Disclaimer

Use it on code you own or are authorised to assess. A clean report does not prove an application is secure.

## License

MIT
