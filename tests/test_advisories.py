import json
from pathlib import Path

import pytest

from nxguard.scanner import scan
from nxguard.versions import (
    DATA_FILE, check_next_version, load_advisories, load_advisory_file,
    load_next_lock_versions, validate_advisory,
)

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "examples" / "my-advisories.json"


def valid_entry(**over):
    entry = {
        "id": "CVE-0000-0001", "title": "t", "severity": "high", "url": "https://example.com",
        "ranges": [{"introduced": "14.0.0", "fixed": "14.2.5"}],
    }
    entry.update(over)
    return entry


def test_bundled_database_is_valid():
    assert len(load_advisory_file(DATA_FILE)) >= 2


@pytest.mark.parametrize("version,advisory_id,affected", [
    ("15.5.27", "CVE-2026-96889", True),
    ("15.5.28", "CVE-2026-96889", False),
    ("16.0.0", "CVE-2026-96889", False),
    ("16.0.1", "CVE-2026-96889", True),
    ("16.4.1", "CVE-2026-96889", False),
    ("15.5.23", "GHSA-2xp9-vwfh-vxw4", True),
    ("15.5.24", "GHSA-2xp9-vwfh-vxw4", False),
    ("16.3.2", "GHSA-2xp9-vwfh-vxw4", True),
    ("16.3.3", "GHSA-2xp9-vwfh-vxw4", False),
    ("15.5.23", "CVE-2026-75604", True),
    ("15.5.24", "CVE-2026-75604", False),
    ("16.3.2", "CVE-2026-75604", True),
    ("16.3.3", "CVE-2026-75604", False),
    ("16.0.0", "GHSA-673q-mjm6-r5xr", True),
    ("16.4.1", "GHSA-673q-mjm6-r5xr", False),
    ("16.2.0", "CVE-2026-94545", True),
    ("16.3.6", "CVE-2026-94545", False),
    ("16.4.4", "CVE-2026-119349", True),
    ("16.4.5", "CVE-2026-119349", False),
    ("15.5.28", "CVE-2026-119347", True),
    ("15.5.29", "CVE-2026-119347", False),
    ("16.4.4", "CVE-2026-119347", True),
    ("16.4.5", "CVE-2026-119347", False),
    ("15.5.28", "CVE-2026-119346", True),
    ("15.5.29", "CVE-2026-119346", False),
    ("16.4.4", "CVE-2026-119346", True),
    ("16.4.5", "CVE-2026-119346", False),
])
def test_new_bundled_advisory_boundaries(version, advisory_id, affected):
    hits = {hit["id"] for hit in check_next_version(version)}
    assert (advisory_id in hits) is affected


def test_example_file_is_valid():
    assert load_advisory_file(EXAMPLE)


@pytest.mark.parametrize("version,affected", [
    ("14.1.1", True),    # first affected version of the example advisory
    ("14.1.0", False),   # one below 'introduced'
    ("15.5.20", True),   # last affected on the 15 line
    ("15.5.21", False),  # 'fixed' itself is NOT affected
    ("16.0.0", True),
    ("16.2.10", True),
    ("16.2.11", False),
])
def test_range_boundaries(version, affected):
    ids = {h["id"] for h in check_next_version(version, load_advisories([EXAMPLE]))}
    assert ("CVE-2026-64649" in ids) is affected


@pytest.mark.parametrize("bad,fragment", [
    ({"title": None}, "'title'"),
    ({"severity": "huge"}, "'severity'"),
    ({"url": "nope"}, "'url'"),
    ({"ranges": []}, "'ranges'"),
    ({"ranges": [{"introduced": "15.0", "fixed": "15.1.0"}]}, "introduced"),
    ({"ranges": [{"introduced": "15.1.0", "fixed": "15.0.0"}]}, "lower than fixed"),
    ({"package": "react"}, "'package'"),
])
def test_validation_catches_mistakes(bad, fragment):
    errors = validate_advisory(valid_entry(**bad))
    assert any(fragment in e for e in errors), errors


def test_valid_entry_has_no_errors():
    assert validate_advisory(valid_entry()) == []


def test_user_entry_overrides_bundled_id(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(json.dumps([valid_entry(id="CVE-2025-29927", ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}])]))
    ids_for_15 = {h["id"] for h in check_next_version("15.0.0", load_advisories([f]))}
    assert "CVE-2025-29927" not in ids_for_15


def test_scan_uses_project_advisory_file_and_note(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "my.json").write_text(EXAMPLE.read_text())
    (tmp_path / ".nxguard.toml").write_text('advisories = ["my.json"]\n')
    hits = [f for f in scan(tmp_path) if f.rule_id == "NXT006" and "CVE-2026-64649" in f.title]
    assert len(hits) == 1
    assert hits[0].severity.name == "HIGH" and hits[0].confidence == "low"
    assert "custom server" in hits[0].message


def test_package_lock_resolved_version_overrides_declared_range(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "^15.5.7"}}')
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {}, "node_modules/next": {"version": "15.5.29"}},
    }))
    assert not [f for f in scan(tmp_path) if f.rule_id == "NXT006"]


@pytest.mark.parametrize(
    "filename,contents,expected",
    [
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      next:\n        specifier: ^15.5.7\n        version: 15.5.29\n", "15.5.29"),
        ("yarn.lock", '"next@^15.5.7":\n  version "15.5.29"\n', "15.5.29"),
        ("yarn.lock", '"next@npm:^15.5.7":\n  version: 15.5.29\n', "15.5.29"),
        ("package-lock.json", '{"dependencies":{"next":{"version":"15.5.29"}}}', "15.5.29"),
    ],
)
def test_supported_lockfile_formats_resolve_next_version(tmp_path, filename, contents, expected):
    (tmp_path / filename).write_text(contents)
    assert load_next_lock_versions(tmp_path, {"": "^15.5.7"}) == {"": expected}


def test_missing_lockfile_groups_low_confidence_advisories_as_unconfirmed(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.23"}}')
    hits = [f for f in scan(tmp_path) if f.rule_id == "NXT006"]
    grouped = [f for f in hits if f.title.startswith("Potential Next.js advisories")]
    assert len(grouped) == 1
    assert grouped[0].status == "needs-verification"
    assert "no supported lockfile" in grouped[0].message.lower()


def test_image_advisory_applicability_is_reported(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.23"}}')
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {}, "node_modules/next": {"version": "15.5.23"}},
    }))
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text('import Image from "next/image";')
    findings = [f for f in scan(tmp_path) if "Image Optimization" in f.message]
    assert findings
    assert all(f.status == "active" for f in findings)


def test_malformed_file_gives_readable_error(tmp_path):
    f = tmp_path / "bad.json"
    f.write_text("{not json")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_advisory_file(f)
