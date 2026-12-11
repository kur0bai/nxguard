"""Known-vulnerable Next.js version checks, driven by a JSON advisory database.

The bundled database lives in `data/advisories.json`. You can add your own entries
in a separate file and load it with `--advisories FILE` or the `advisories` key in
`.nxguard.toml`. See docs/ADDING_ADVISORIES.md.

The bundled data is a small, hand-verified seed. Next.js publishes many advisories
each year, so treat it as a quick signal and confirm with `npm audit` or OSV.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_SEMVER = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?")
_PLAIN = re.compile(r"\d+\.\d+\.\d+")
DATA_FILE = Path(__file__).parent / "data" / "advisories.json"
SEVERITIES = {"info", "low", "medium", "high", "critical"}
CONFIDENCES = {"low", "medium", "high"}
CONDITIONS = {"image_optimization", "windows_filesystem", "app_router", "edge_runtime"}
LOCKFILE_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}


def parse_version(spec: str) -> tuple[int, int, int, str] | None:
    """Extract the first semver in a range string like '^14.1.0' or '15.0.4'."""
    m = _SEMVER.search(spec or "")
    if not m:
        return None
    return int(m[1]), int(m[2]), int(m[3]), m[4] or ""


def _triple(version: str) -> tuple[int, int, int]:
    return tuple(int(p) for p in version.split("."))  # type: ignore[return-value]


def validate_advisory(entry: object) -> list[str]:
    """Return a list of problems with one advisory entry (empty list means valid)."""
    if not isinstance(entry, dict):
        return ["entry must be a JSON object"]
    errors: list[str] = []
    for key in ("id", "title", "url"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            errors.append(f"'{key}' is required and must be a non-empty string")
    if isinstance(entry.get("url"), str) and not entry["url"].startswith(("http://", "https://")):
        errors.append("'url' must start with http:// or https://")
    if entry.get("package", "next") != "next":
        errors.append("'package' must be 'next' (only Next.js is supported for now)")
    if str(entry.get("severity", "")).lower() not in SEVERITIES:
        errors.append(f"'severity' must be one of {sorted(SEVERITIES)}")
    if str(entry.get("confidence", "medium")).lower() not in CONFIDENCES:
        errors.append(f"'confidence' must be one of {sorted(CONFIDENCES)}")
    if "aliases" in entry and not (isinstance(entry["aliases"], list) and all(isinstance(a, str) for a in entry["aliases"])):
        errors.append("'aliases' must be a list of strings")
    if "conditions" in entry and not (
        isinstance(entry["conditions"], list)
        and all(isinstance(condition, str) and condition in CONDITIONS for condition in entry["conditions"])
    ):
        errors.append(f"'conditions' must be a list containing only {sorted(CONDITIONS)}")
    ranges = entry.get("ranges")
    if not isinstance(ranges, list) or not ranges:
        errors.append("'ranges' must be a non-empty list of {introduced, fixed}")
        return errors
    for i, r in enumerate(ranges):
        if not isinstance(r, dict):
            errors.append(f"ranges[{i}] must be an object")
            continue
        intro, fixed = r.get("introduced"), r.get("fixed")
        if not (isinstance(intro, str) and _PLAIN.fullmatch(intro)):
            errors.append(f"ranges[{i}].introduced must look like 14.1.1")
        if not (isinstance(fixed, str) and _PLAIN.fullmatch(fixed)):
            errors.append(f"ranges[{i}].fixed must look like 15.5.21")
        if isinstance(intro, str) and isinstance(fixed, str) and _PLAIN.fullmatch(intro) and _PLAIN.fullmatch(fixed):
            if _triple(intro) >= _triple(fixed):
                errors.append(f"ranges[{i}]: introduced ({intro}) must be lower than fixed ({fixed})")
    return errors


def load_advisory_file(path: str | Path) -> list[dict]:
    """Load and validate one advisory file. Raises ValueError with a readable message."""
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as e:
        raise ValueError(f"cannot read advisory file {p}: {e}") from e
    except json.JSONDecodeError as e:
        raise ValueError(f"{p} is not valid JSON: {e}") from e
    if not isinstance(data, list):
        raise ValueError(f"{p}: top level must be a JSON list of advisories")
    problems = []
    for i, entry in enumerate(data):
        label = entry.get("id", f"#{i}") if isinstance(entry, dict) else f"#{i}"
        problems += [f"{p.name} [{label}]: {msg}" for msg in validate_advisory(entry)]
    if problems:
        raise ValueError("invalid advisory data:\n  " + "\n  ".join(problems))
    return data


def load_advisories(extra_paths: list[str | Path] | tuple = ()) -> list[dict]:
    """Bundled advisories plus any user files. A user entry with the same id replaces the bundled one."""
    merged: dict[str, dict] = {a["id"]: a for a in load_advisory_file(DATA_FILE)}
    for path in extra_paths:
        for a in load_advisory_file(path):
            merged[a["id"]] = a
    return list(merged.values())


def check_next_version(spec: str, advisories: list[dict] | None = None) -> list[dict]:
    """Return advisory hits for a declared Next.js version or range string."""
    v = parse_version(spec)
    if v is None:
        return []
    triple = v[:3]
    hits: list[dict] = []
    for adv in advisories if advisories is not None else load_advisories():
        for r in adv["ranges"]:
            if _triple(r["introduced"]) <= triple < _triple(r["fixed"]):
                hits.append(
                    {
                        "id": adv["id"],
                        "title": adv["title"],
                        "severity": adv["severity"].lower(),
                        "confidence": adv.get("confidence", "medium").lower(),
                        "fixed": r["fixed"],
                        "url": adv["url"],
                        "note": adv.get("note", ""),
                        "conditions": adv.get("conditions", []),
                    }
                )
                break
    return hits


def _package_lock_versions(path: Path) -> dict[str, str]:
    try:
        lock = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(lock, dict):
        return {}
    resolved: dict[str, str] = {}
    packages = lock.get("packages", {})
    if isinstance(packages, dict):
        for location, package in packages.items():
            if location == "node_modules/next" or location.endswith("/node_modules/next"):
                version = package.get("version") if isinstance(package, dict) else None
                if isinstance(version, str):
                    resolved[location.removesuffix("/node_modules/next")] = version
    if isinstance(lock.get("dependencies"), dict):
        def visit(dependencies: dict, parent: str = "") -> None:
            for name, package in dependencies.items():
                if not isinstance(package, dict):
                    continue
                location = f"{parent}/node_modules/{name}".strip("/")
                if name == "next" and isinstance(package.get("version"), str):
                    resolved[location.removesuffix("/node_modules/next")] = package["version"]
                nested = package.get("dependencies")
                if isinstance(nested, dict):
                    visit(nested, location)

        visit(lock["dependencies"])
    return resolved


def _pnpm_lock_versions(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    resolved: dict[str, str] = {}
    current_importer: str | None = None
    in_importers = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if line == "importers:":
            in_importers = True
            index += 1
            continue
        if in_importers and line and not line.startswith((" ", "\t", "#")):
            break
        importer = re.match(r"^  ([^#\s].*):\s*$", line)
        if importer and in_importers:
            current_importer = importer.group(1).strip("'\"")
            index += 1
            continue
        if current_importer and re.match(r"^\s{6}next:\s*(.*)$", line):
            inline = re.match(r"^\s{6}next:\s*(.*)$", line).group(1).strip()
            version = re.search(r"\bversion:\s*['\"]?([^'\"\s,)]+)", inline)
            if version is None and inline and inline != "{}":
                version = re.match(r"['\"]?([^'\"\s,)]+)", inline)
            if version is None:
                for nested in lines[index + 1:index + 5]:
                    version = re.match(r"^\s+version:\s*['\"]?([^'\"\s,)]+)", nested)
                    if version:
                        break
                    if nested and len(nested) - len(nested.lstrip()) <= 4:
                        break
            if version:
                key = "" if current_importer == "." else current_importer.removeprefix("./")
                resolved[key] = version.group(1).split("(", 1)[0]
        index += 1
    return resolved


def _yarn_lock_versions(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    resolved: dict[str, str] = {}
    selectors: list[str] = []
    version: str | None = None
    for line in text.splitlines() + [""]:
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            if version:
                for selector in selectors:
                    resolved[selector.strip().strip('"\'')] = version
            selectors = [
                item.strip().strip('"\'')
                for item in line.rstrip()[:-1].split(",")
                if item.strip()
            ]
            version = None
        else:
            match = re.match(r'^\s+version\s*:?\s*["\']?([^"\'\s]+)', line)
            if match:
                version = match.group(1)
    if version:
        for selector in selectors:
            resolved[selector] = version
    return resolved


def load_next_lock_versions(
    root: str | Path, package_specs: dict[str, str]
) -> dict[str, str]:
    """Resolve Next.js versions from supported lockfiles, keyed by package directory."""
    project_root = Path(root).resolve()
    lockfiles = sorted(
        path for path in project_root.rglob("*")
        if path.is_file()
        and path.name in LOCKFILE_NAMES
        and not any(part in {"node_modules", ".git", ".next", "dist", "build"} for part in path.parts)
    )
    found: dict[str, tuple[int, str]] = {}
    for lockfile in lockfiles:
        parent = lockfile.parent.resolve()
        if lockfile.name == "package-lock.json":
            versions = _package_lock_versions(lockfile)
            for package_dir in package_specs:
                package_path = (project_root / package_dir).resolve()
                try:
                    relative = package_path.relative_to(parent).as_posix()
                except ValueError:
                    continue
                locations = [relative, *relative.split("/")]
                candidates = [versions.get(f"{location}/node_modules/next".strip("/")) for location in locations]
                candidates += [versions.get("node_modules/next")]
                resolved = next((value for value in candidates if value), None)
                depth = len(package_path.relative_to(parent).parts)
                if resolved and (package_dir not in found or depth < found[package_dir][0]):
                    found[package_dir] = (depth, resolved)
        elif lockfile.name == "pnpm-lock.yaml":
            versions = _pnpm_lock_versions(lockfile)
            for package_dir in package_specs:
                package_path = (project_root / package_dir).resolve()
                try:
                    relative = package_path.relative_to(parent).as_posix()
                except ValueError:
                    continue
                importer = "" if relative == "." else relative
                resolved = versions.get(importer)
                depth = len(package_path.relative_to(parent).parts)
                if resolved and (package_dir not in found or depth < found[package_dir][0]):
                    found[package_dir] = (depth, resolved)
        else:
            versions = _yarn_lock_versions(lockfile)
            for package_dir, spec in package_specs.items():
                package_path = (project_root / package_dir).resolve()
                try:
                    package_path.relative_to(parent)
                except ValueError:
                    continue
                selector = f"next@{spec}"
                resolved = next(
                    (value for key, value in versions.items()
                     if selector in key.split(",") or f"next@npm:{spec}" in key.split(",")),
                    None,
                )
                if resolved and (package_dir not in found or len(package_path.parts) - len(parent.parts) < found[package_dir][0]):
                    found[package_dir] = (len(package_path.parts) - len(parent.parts), resolved)
    return {package_dir: version for package_dir, (_, version) in found.items()}
