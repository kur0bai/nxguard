# Researching vulnerabilities and adding them to nxguard

This guide teaches a repeatable process: find a vulnerability, understand it, and map it into the tool. The bundled database includes the critical advisories listed by the [Next.js security advisories page](https://github.com/vercel/next.js/security/advisories?query=severity%3Acritical).
There are two different kinds of knowledge, and they go in different places.

| Kind | Example | Where it goes | Effort |
|------|---------|---------------|--------|
| **Version data** ("Next.js 14.1.1 to 15.5.20 is affected") | CVE-2025-29927, React2Shell | `advisories.json` (data, no code) | 15 minutes |
| **Code pattern** ("this way of writing a Server Action is unsafe") | Unauthenticated Server Action, SSRF sink | A rule in `src/nxguard/rules/` (code) | 1 to 3 hours |

Many advisories are only version data. Some also teach a coding pattern you can detect. Always ask both questions.

---

## Part 1: Researching an advisory

### Where to look (most to least trustworthy)

1. **The vendor's own advisory**: `github.com/vercel/next.js/security/advisories` (GHSA pages) and the Next.js blog. This is the source of truth for what the maintainers say.
2. **OSV (`osv.dev`)**: a machine-readable mirror. Its "affected ranges" use `introduced` and `fixed` events, which is exactly the format this tool's database uses.
3. **The fix commit and release notes**, linked from the advisory. Reading the diff is how you learn *what the bug really was*.
4. **NVD / CVE record**: good for CVSS and CWE, often thin on version detail.
5. **Blog posts and write-ups**: useful for understanding, but never copy version numbers from them without checking a primary source.

### Questions to answer for every advisory

- **What is the weakness class?** (SSRF, auth bypass, cache poisoning, DoS, RCE.) Note the CWE.
- **Which versions are affected?** Write down every `introduced`/`fixed` pair. Next.js backports fixes, so one advisory usually has one fixed version *per release line*.
- **What conditions must be true?** This is the step people skip. Real examples from the 2026 advisories: only custom servers, only Windows hosts, only the Pages Router, only apps using `use cache`, only self-hosted (not Vercel). A version match without the condition is a *possible* exposure, not a confirmed one.
- **What is the fix and the workaround?** Both go into the finding's remediation text.
- **Can static analysis see it?** If it depends on runtime state or the deployment environment, it is version data only.

If you cannot find a number in a primary source, do not guess. Leave the entry out or say what you could not verify in `note`.

---

## Part 2: Adding version data (the database)

The database is a JSON list. Each entry looks like this:

```json
{
  "id": "CVE-2026-64649",
  "aliases": ["GHSA-89xv-2m56-2m9x"],
  "package": "next",
  "title": "Server-Side Request Forgery in Server Actions on custom servers",
  "severity": "high",
  "confidence": "low",
  "ranges": [
    { "introduced": "14.1.1", "fixed": "15.5.21" },
    { "introduced": "16.0.0", "fixed": "16.2.11" }
  ],
  "note": "Only apps that run a custom server are exposed. ...",
  "url": "https://github.com/vercel/next.js/security/advisories/GHSA-89xv-2m56-2m9x"
}
```

| Field | Meaning |
|-------|---------|
| `id` | The CVE if there is one, otherwise the GHSA id. Must be unique. |
| `aliases` | Other ids for the same issue, for searching. |
| `package` | Must be `"next"` for now. |
| `severity` | `info`, `low`, `medium`, `high`, `critical`. Map GitHub's `Moderate` rating to `medium`. |
| `confidence` | How sure the tool is when the version matches. Use `low` when the issue needs a condition the tool cannot check. |
| `ranges` | A version `v` is affected when `introduced <= v < fixed`. **`fixed` itself is not affected.** |
| `note` | Conditions and caveats. It is printed in the finding. |
| `url` | Primary source. |

### Worked example: GHSA-89xv-2m56-2m9x

1. Open `osv.dev/GHSA-89xv-2m56-2m9x`. The affected ranges are:

   | introduced | fixed |
   |------------|-------|
   | 14.1.1 | 15.5.21 |
   | 16.0.0 | 16.2.11 |

   You can copy these straight into `ranges`. Two rows means two range objects.
2. Read the summary: it only affects **custom servers**. The tool cannot check that, so set `confidence` to `low` and put the condition in `note`.
3. Take the workaround from the advisory ("validate `Host` and `X-Forwarded-Host` at your proxy") and add it to `note`.
4. Save it. This exact entry is in `examples/my-advisories.json`.

### Use your own file (recommended)

Keep your research in your own file so you can iterate without touching the bundled data.

```bash
# 1. Write or edit the file
cp examples/my-advisories.json my-advisories.json

# 2. Check it for mistakes (bad ranges, wrong severity, missing url...)
nxguard --validate-advisories my-advisories.json

# 3. Ask "which advisories affect this version?"
nxguard --check-version 15.5.7 --advisories my-advisories.json
nxguard --check-version 15.5.21 --advisories my-advisories.json   # should be clean

# 4. Scan a real project with it
nxguard ./some-app --advisories my-advisories.json
```

Or load it automatically for a project by adding this to `.nxguard.toml`:

```toml
advisories = ["my-advisories.json"]
```

A user entry with the same `id` as a bundled one replaces it.

### Test the boundaries

Most mistakes are off by one. For every range, test the version just below `introduced`, the `introduced` version, the version just below `fixed`, and `fixed` itself. `tests/test_advisories.py` has a ready-made pattern (`test_range_boundaries`); copy it for your advisory.

### Contributing it back

Move the entry into `src/nxguard/data/advisories.json`, run `pytest`, and commit. The tests validate the bundled file, so a malformed entry fails CI.

### Common pitfalls

- **Backports.** Fixes ship to several lines at once (for example 14.2.25 and 15.2.3). Make one range per line, not one range for everything.
- **Range vs installed version.** `package.json` says `^15.1.0`, but the lockfile may resolve to 15.5.9. The tool reads the declared version, so findings say "confirm the installed version". A good future improvement is reading `package-lock.json`.
- **Canary and pre-release builds** are ignored by the comparison. Mention them in `note` if the advisory does.
- **Do not set `confidence` higher than the evidence.** A noisy `high` finding trains users to ignore the tool.

---

## Part 3: Turning a vulnerability into a detection rule

Use this when the advisory teaches something that shows up in application code, not just in the framework. It is also how you find *new* issues in apps.

### The workflow

1. **Understand the bug class from the fix.** Open the fix commit linked from the advisory and read the diff. Ask: what did the vulnerable code do that the fixed code does not?
2. **Decide if code can show it.** Good candidates: missing checks, dangerous calls, unsafe config values. Poor candidates: timing, runtime state, anything that needs the deployed environment.
3. **Write the fixtures first.** In `tests/fixtures/` add a small file that is vulnerable, and a near-identical file that is safe. If you cannot write a clear safe version, the rule will produce false positives.
4. **Write the failing test.** In `tests/test_rules.py`, assert the vulnerable fixture is flagged and the safe one is not.
5. **Implement the rule** (see below).
6. **Run it on real code.** Scan 3 or more real open-source projects and read every finding. This is where false positives appear. In this project's first real-world run, it flagged login actions, placeholder passwords, test files, and a redirect that had been sanitised. Each became a fix and a regression test.
7. **Set severity and confidence honestly**, and write remediation text that tells the developer exactly what to change.
8. **Document it** in the README rule table.

### Anatomy of a rule

```python
# src/nxguard/rules/nextjs.py
@rule("NXT013", "nextjs")                    # id and framework ("nextjs", "nestjs" or "common")
def my_new_rule(project: Project) -> list[Finding]:
    out = []
    for f in project.files:                  # every JS/TS file, comments already stripped
        for m in re.finditer(r"somePattern", f.code):
            out.append(f.finding(
                "NXT013", "Short title", Severity.MEDIUM, "medium", m.start(),
                "What is wrong and why it matters.",
                "Exactly how to fix it.",
                "CWE-000",
            ))
    return out
```

Helpers you can reuse:
- `entry_points(project)`: Server Actions, route handlers and Nest handlers, each with its function body and the names that come from request input.
- `tainted_names` / `uses_tainted` in `utils.py`: track which variables derive from request input.
- `project.auth_regex()`: "does this body check authentication?", configurable by the user.
- `project.packages`, `project.deps`: every `package.json`, for dependency checks.

### Reading the 2026 advisories as rule ideas

Some of the advisories listed on the GitLab Advisory Database for `next` suggest patterns worth checking in application code. These are ideas to research, not verified rules:

- **Server Actions and SSRF**: do any actions use the `Host` or `X-Forwarded-Host` header to build a URL?
- **Cache issues with `use cache`**: are per-user values (cookies, headers, session data) read inside a cached function? That could leak data between users.
- **`origin: null` and CSRF checks**: does config weaken the Server Actions origin check? (`NXT007` already covers wildcard `allowedOrigins`.)
- **`beforeInteractive` scripts** built from untrusted input.

For each, follow the workflow above: read the advisory, read the fix, write a vulnerable and a safe fixture, then decide if a rule is feasible.

---

## Part 4: Practising safely

- Use only code and systems you own or are authorised to test.
- To confirm that the tool detects a vulnerable *version*, create a throwaway project in a local lab (`npx create-next-app@14.2.24 lab`) and run `nxguard lab`. You do not need to exploit anything to test version data.
- To understand a bug itself, read the advisory and the fix diff first. Reproducing it, if you want to, belongs in your own isolated lab.
- If scanning real open-source projects turns up a genuine vulnerability, report it privately to the maintainers (usually through the repository's "Report a vulnerability" security tab) before writing about it.

## Checklist

- [ ] Primary source found (GHSA / vendor advisory), id and URL recorded
- [ ] Every `introduced`/`fixed` pair copied, one range per release line
- [ ] Conditions captured in `note`, `confidence` lowered if they cannot be checked
- [ ] `nxguard --validate-advisories` passes
- [ ] Boundary versions tested (`introduced`, `fixed - 1`, `fixed`)
- [ ] If a code pattern exists: vulnerable and safe fixtures, a test, and a real-world false-positive pass
