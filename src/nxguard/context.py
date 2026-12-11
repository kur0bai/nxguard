from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Severity
from .utils import line_of, snippet_at, strip_comments
from .versions import load_next_lock_versions

SKIP_DIRS = {"node_modules", ".next", "dist", "build", "out", ".git", "coverage", ".turbo", ".vercel"}
CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
# Test, mock and story files are not shipped, so findings there are noise.
_TEST_FILE = re.compile(r"(^|/)(__tests__|__mocks__|e2e|tests?)/|\.(spec|test|e2e-spec|stories)\.[jt]sx?$")

DEFAULT_AUTH_FUNCS = [
    "auth", "getServerSession", "getSession", "getToken", "currentUser", "getCurrentUser",
    "getUser", "verifySession", "requireUser", "requireAuth", "requireSession", "validateRequest",
    "withAuth", "assertAuth", "checkAuth", "requireRole", "authenticate", "isAuthenticated",
    "verifyToken", "getKindeServerSession", "clerkClient", "protect",
]


@dataclass
class SourceFile:
    path: Path
    rel: str
    raw: str
    code: str  # comments blanked, same offsets as raw

    @property
    def directive_client(self) -> bool:
        return bool(re.match(r"\s*['\"]use client['\"]", self.code))

    @property
    def directive_server(self) -> bool:
        return bool(re.match(r"\s*['\"]use server['\"]", self.code))

    def finding(self, rule_id, title, severity, confidence, offset, message, remediation, cwe="", refs=None):
        return Finding(
            rule_id=rule_id, title=title, severity=severity, confidence=confidence,
            file=self.rel, line=line_of(self.raw, offset), message=message,
            remediation=remediation, cwe=cwe, snippet=snippet_at(self.raw, offset),
            references=refs or [],
        )


@dataclass
class Project:
    root: Path
    files: list[SourceFile] = field(default_factory=list)
    package: dict = field(default_factory=dict)
    packages: dict[str, dict] = field(default_factory=dict)  # rel dir -> parsed package.json
    lock_versions: dict[str, str] = field(default_factory=dict)
    auth_funcs: list[str] = field(default_factory=lambda: list(DEFAULT_AUTH_FUNCS))
    public_actions: list[str] = field(default_factory=list)
    ignore_rules: set[str] = field(default_factory=set)
    extra_advisories: list[Path] = field(default_factory=list)  # user advisory JSON files

    @staticmethod
    def _deps_of(pkg: dict) -> dict[str, str]:
        out: dict[str, str] = {}
        for key in ("dependencies", "devDependencies"):
            out.update(pkg.get(key, {}) or {})
        return out

    @property
    def deps(self) -> dict[str, str]:
        """Dependencies from every package.json in the tree (monorepo friendly)."""
        out: dict[str, str] = {}
        for pkg in self.packages.values():
            out.update(self._deps_of(pkg))
        return out

    def env_files(self) -> list[Path]:
        found = []
        for p in sorted(self.root.rglob(".env*")):
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(self.root).parts):
                found.append(p)
        return found

    @property
    def is_next(self) -> bool:
        return "next" in self.deps or any(f.rel.count("/") <= 2 and re.fullmatch(r"(.*/)?next\.config\.\w+", f.rel) for f in self.files)

    @property
    def is_nest(self) -> bool:
        return any(d.startswith("@nestjs/") for d in self.deps) or any(
            "@nestjs/common" in f.code for f in self.files[:200]
        )

    def validate(self) -> None:
        if not (self.is_next or self.is_nest):
            raise ValueError(
                f"{self.root} is not a supported project; expected a Next.js or NestJS project"
            )

    def auth_regex(self) -> re.Pattern:
        names = "|".join(re.escape(n) for n in self.auth_funcs)
        return re.compile(rf"\b(?:{names})\s*\(|\bsession\b|\buser\b\s*(?:=|\?|!)")

    def glob_files(self, pattern: str) -> list[SourceFile]:
        rx = re.compile(pattern)
        return [f for f in self.files if rx.search(f.rel)]


def load_project(root: str | Path) -> Project:
    root = Path(root).resolve()
    proj = Project(root=root)
    for pkg in sorted(root.rglob("package.json")):
        rel_parts = pkg.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts) or not pkg.is_file():
            continue
        try:
            data = json.loads(pkg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        proj.packages["/".join(rel_parts[:-1])] = data
    proj.package = proj.packages.get("", {})
    package_specs = {
        rel_dir: spec
        for rel_dir, pkg in proj.packages.items()
        if (spec := proj._deps_of(pkg).get("next"))
    }
    proj.lock_versions = load_next_lock_versions(root, package_specs)
    cfg = root / ".nxguard.toml"
    if cfg.is_file():
        try:
            data = tomllib.loads(cfg.read_text(encoding="utf-8"))
            proj.auth_funcs += list(data.get("auth_functions", []))
            proj.public_actions += list(data.get("public_actions", []))
            proj.ignore_rules |= set(data.get("ignore_rules", []))
            proj.extra_advisories += [root / p for p in data.get("advisories", [])]
        except (OSError, tomllib.TOMLDecodeError):
            pass
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix not in CODE_EXT or not path.is_file():
            continue
        if _TEST_FILE.search(path.relative_to(root).as_posix()):
            continue
        if path.stat().st_size > 1_000_000:
            continue
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        proj.files.append(SourceFile(path, path.relative_to(root).as_posix(), raw, strip_comments(raw)))
    return proj
