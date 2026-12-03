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
                    }
                )
                break
    return hits
