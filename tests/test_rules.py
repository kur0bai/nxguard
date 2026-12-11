import json
import time
from pathlib import Path

import pytest

from nxguard.cli import main
from nxguard.models import Severity
from nxguard.scanner import scan
from nxguard.utils import strip_comments
from nxguard.versions import check_next_version

FIX = Path(__file__).parent / "fixtures"


def ids(findings):
    return {f.rule_id for f in findings}


def by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


@pytest.fixture(scope="module")
def next_findings():
    return scan(FIX / "vuln-next")


@pytest.fixture(scope="module")
def nest_findings():
    return scan(FIX / "vuln-nest")


def test_next_expected_rules(next_findings):
    expected = {"NXT001", "NXT004", "NXT005", "NXT006", "NXT007", "NXT008", "NXT010", "NXT011", "NXT012",
                "TNT001", "TNT002", "TNT003", "TNT004", "TNT005", "COM002"}
    missing = expected - ids(next_findings)
    assert not missing, f"missing: {missing}"


def test_server_action_auth_targets(next_findings):
    flagged = {f.snippet for f in by_rule(next_findings, "NXT001")}
    assert any("deleteUser" in s for s in flagged)
    assert not any("login" in s for s in flagged), "login is public by name heuristic"


def test_version_findings(next_findings):
    titles = " ".join(f.title for f in by_rule(next_findings, "NXT006"))
    assert "CVE-2025-66478" in titles


def test_nest_expected_rules(nest_findings):
    expected = {"NST001", "NST002", "NST004", "NST005", "NST006", "NST007", "NST008", "NST009",
                "NST010", "NST011", "NST012", "NST013"}
    missing = expected - ids(nest_findings)
    assert not missing, f"missing: {missing}"


def test_safe_project_is_clean():
    findings = scan(FIX / "safe-next", Severity.LOW)
    assert findings == [], [(f.rule_id, f.file, f.line) for f in findings]


def test_scan_rejects_unsupported_project_before_rules(tmp_path):
    with pytest.raises(ValueError, match="expected a Next.js or NestJS project"):
        scan(tmp_path)


def test_cli_without_path_scans_current_working_directory(tmp_path, monkeypatch, capsys):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        "export default function Page({ searchParams }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: searchParams.bio }} />;\n"
        "}\n"
    )
    monkeypatch.chdir(tmp_path)
    assert main(["-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "NXT005" for f in report["findings"])


def test_cli_reports_unsupported_project(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["-f", "json"]) == 2
    assert "expected a Next.js or NestJS project" in capsys.readouterr().err


def test_comment_stripping_keeps_urls_and_offsets():
    src = 'const u = "http://x.test"; // trailing\n/* block */ const a = 1;'
    out = strip_comments(src)
    assert len(out) == len(src)
    assert "http://x.test" in out
    assert "trailing" not in out and "block" not in out


@pytest.mark.parametrize("spec,expect", [
    ("15.1.0", True), ("^15.5.7", False), ("14.2.24", True), ("14.2.25", False),
    ("13.5.8", True), ("16.0.6", True), ("16.0.7", False), ("^15.2.3", True),
])
def test_version_check(spec, expect):
    known_critical_ids = {"CVE-2025-29927", "CVE-2025-66478"}
    hits = check_next_version(spec)
    assert any(hit["id"] in known_critical_ids for hit in hits) is expect


def test_inline_ignore(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        "export default function P({ searchParams }) {\n"
        "  // nxguard-ignore: NXT005\n"
        "  return <div dangerouslySetInnerHTML={{ __html: searchParams.x }} />;\n}\n"
    )
    assert "NXT005" not in ids(scan(tmp_path))


def _action_project(tmp_path, body):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/actions.ts").write_text(
        '"use server";\nimport { auth } from "@/auth";\nimport { redirect } from "next/navigation";\n'
        "export async function go(formData: FormData) {\n  await auth();\n" + body + "\n}\n"
    )
    return tmp_path


def test_sanitised_input_is_not_flagged(tmp_path):
    p = _action_project(tmp_path,
        "  const sub = String(formData.get('s')).replace(/[^a-z0-9-]/g, '');\n"
        "  redirect(`https://${sub}.example.com`);")
    assert "TNT002" not in ids(scan(p))


def test_raw_input_redirect_is_flagged(tmp_path):
    p = _action_project(tmp_path,
        "  const next = formData.get('next');\n  redirect(next as string);")
    assert "TNT002" in ids(scan(p))


def test_redirect_helper_is_followed_across_files(tmp_path):
    p = _action_project(tmp_path,
        "  const next = formData.get('next');\n  redirect(sanitizeRedirect(next as string));")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/redirect.ts").write_text(
        'export function sanitizeRedirect(value: string) {\n'
        '  if (!value.startsWith("/") || value.startsWith("//")) return "/";\n'
        '  return value;\n'
        '}\n'
    )
    action_file = tmp_path / "app/actions.ts"
    action_file.write_text(
        action_file.read_text().replace(
            'import { redirect } from "next/navigation";',
            'import { redirect } from "next/navigation";\n'
            'import { sanitizeRedirect } from "../lib/redirect";',
        )
    )
    assert "TNT002" not in ids(scan(p))


def test_redirect_helper_without_validation_does_not_hide_finding(tmp_path):
    p = _action_project(tmp_path,
        "  const next = formData.get('next');\n  redirect(sanitizeRedirect(next as string));")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/redirect.ts").write_text(
        "export function sanitizeRedirect(value: string) { return value; }\n"
    )
    action_file = tmp_path / "app/actions.ts"
    action_file.write_text(
        action_file.read_text().replace(
            'import { redirect } from "next/navigation";',
            'import { redirect } from "next/navigation";\n'
            'import { sanitizeRedirect } from "../lib/redirect";',
        )
    )
    finding = by_rule(scan(p), "TNT002")[0]
    assert finding.confidence == "medium"


def test_unresolved_sanitizer_keeps_redirect_finding_at_medium_confidence(tmp_path):
    p = _action_project(tmp_path,
        "  const next = formData.get('next');\n  redirect(sanitizeRedirect(next as string));")
    finding = by_rule(scan(p), "TNT002")[0]
    assert finding.confidence == "medium"


def test_ssrf_allowlist_lookup_is_not_high_confidence(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app/api/proxy").mkdir(parents=True)
    (tmp_path / "app/api/proxy/route.ts").write_text(
        "const ALLOWED_ENDPOINTS = { catalog: 'https://catalog.example' };\n"
        "export async function GET(request: Request) {\n"
        "  const service = request.nextUrl.searchParams.get('service');\n"
        "  const targetUrl = ALLOWED_ENDPOINTS[service];\n"
        "  return fetch(targetUrl);\n"
        "}\n"
    )
    finding = by_rule(scan(tmp_path), "TNT001")[0]
    assert finding.confidence in {"low", "medium"}


def test_ssrf_request_value_alias_is_medium_confidence(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app/api/proxy").mkdir(parents=True)
    (tmp_path / "app/api/proxy/route.ts").write_text(
        "export async function GET(request: Request) {\n"
        "  const targetUrl = request.nextUrl.searchParams.get('url');\n"
        "  return fetch(targetUrl);\n"
        "}\n"
    )
    finding = by_rule(scan(tmp_path), "TNT001")[0]
    assert finding.confidence == "medium"


def test_ssrf_direct_source_at_sink_is_high_confidence(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app/api/proxy").mkdir(parents=True)
    (tmp_path / "app/api/proxy/route.ts").write_text(
        "export async function GET(request: Request) {\n"
        "  return fetch(request.url);\n"
        "}\n"
    )
    finding = by_rule(scan(tmp_path), "TNT001")[0]
    assert finding.confidence == "high"


def test_eval_without_visible_user_input_has_low_confidence(tmp_path):
    p = _action_project(tmp_path, "  eval('2 + 2');")
    finding = by_rule(scan(p), "TNT006")[0]
    assert finding.confidence == "low"


def test_html_validator_follows_local_sanitizer_implementation(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        'import DOMPurify from "dompurify";\n'
        "function cleanHtml(value: string) { return DOMPurify.sanitize(value); }\n"
        "export default function Page({ searchParams }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: cleanHtml(searchParams.bio) }} />;\n"
        "}\n"
    )
    assert "NXT005" not in ids(scan(tmp_path))


def test_html_validator_traces_sanitized_local_variable(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        'import DOMPurify from "dompurify";\n'
        "export default function Page({ searchParams }) {\n"
        "  const cleanBio = DOMPurify.sanitize(searchParams.bio);\n"
        "  return <div dangerouslySetInnerHTML={{ __html: cleanBio }} />;\n"
        "}\n"
    )
    assert "NXT005" not in ids(scan(tmp_path))


def test_html_validator_does_not_use_sanitizer_declared_after_sink(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        'import DOMPurify from "dompurify";\n'
        "export default function Page({ searchParams }) {\n"
        "  const cleanBio = searchParams.bio;\n"
        "  const view = <div dangerouslySetInnerHTML={{ __html: cleanBio }} />;\n"
        "  const later = DOMPurify.sanitize(cleanBio);\n"
        "  return view;\n"
        "}\n"
    )
    assert "NXT005" in ids(scan(tmp_path))


def test_html_validator_does_not_trust_unsafe_sanitizer_name(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        "function sanitizeHtml(value: string) { return value; }\n"
        "export default function Page({ searchParams }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(searchParams.bio) }} />;\n"
        "}\n"
    )
    finding = by_rule(scan(tmp_path), "NXT005")[0]
    assert finding.confidence == "high"


def test_html_validator_traces_imported_source_to_confidence(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.7"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "app/page.tsx").write_text(
        'import { makeSvg } from "../lib/svg";\n'
        "export default function Page() {\n"
        "  const svg = makeSvg();\n"
        "  return <div dangerouslySetInnerHTML={{ __html: svg }} />;\n"
        "}\n"
    )
    (tmp_path / "lib/svg.ts").write_text(
        "export function makeSvg() { return request.nextUrl.searchParams.get('svg'); }\n"
    )
    finding = by_rule(scan(tmp_path), "NXT005")[0]
    assert finding.confidence == "high"


def test_test_files_are_skipped(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"@nestjs/common": "10.0.0"}}')
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.e2e-spec.ts").write_text("TypeOrmModule.forRoot({ synchronize: true });")
    assert "NST012" not in ids(scan(tmp_path))


def test_nest_monorepo_guard_is_per_app(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"@nestjs/common": "10.0.0"}}')
    ctrl = '@Controller("x")\nexport class C {\n  @Post()\n  create(@Body() d: Dto) { return d; }\n}\n'
    for app, extra in (("a", "providers: [{ provide: APP_GUARD, useClass: G }]"), ("b", "")):
        (tmp_path / app / "src").mkdir(parents=True)
        (tmp_path / app / "src/main.ts").write_text("NestFactory.create(M);")
        (tmp_path / app / "src/x.controller.ts").write_text(ctrl)
        (tmp_path / app / "src/app.module.ts").write_text(f"@Module({{ {extra} }})\nexport class M {{}}")
    files = {f.file.split("/")[0] for f in scan(tmp_path) if f.rule_id == "NST001"}
    assert files == {"b"}


def test_cli_json_and_fail_on(tmp_path, capsys):
    code = main([str(FIX / "vuln-next"), "-f", "json", "--fail-on", "high"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["findings"] and data["tool"] == "nxguard"


def test_cli_ai_provider_enriches_report_without_suppressing_findings(capsys, monkeypatch):
    def add_review(findings, path, provider, model):
        assert path == str(FIX / "vuln-next")
        assert provider == "ollama"
        assert model == "qwen2.5"
        findings[0].ai_verdict = "likely_false_positive"
        findings[0].ai_analysis = "The code appears to use a constant."
        findings[0].ai_recommendation = "Verify the value remains constant."

    monkeypatch.setattr("nxguard.cli.review_findings", add_review)
    code = main(["-p", str(FIX / "vuln-next"), "-f", "json", "-ai", "ollama", "--ai-model", "qwen2.5"])
    data = json.loads(capsys.readouterr().out)

    assert code == 0
    assert data["findings"]
    assert data["findings"][0]["ai_verdict"] == "likely_false_positive"


def test_cli_hides_ai_false_positives_unless_requested(capsys, monkeypatch):
    def suppress_findings(findings, path, provider, model):
        for finding in findings:
            finding.ai_verdict = "likely_false_positive"
            finding.ai_analysis = "The value is validated before use."
            finding.ai_recommendation = "Keep the validation in place."
            finding.status = "suppressed"

    monkeypatch.setattr("nxguard.cli.review_findings", suppress_findings)
    args = [str(FIX / "vuln-next"), "-f", "json", "-ai", "ollama", "--fail-on", "high"]
    assert main(args) == 0
    hidden = json.loads(capsys.readouterr().out)
    assert hidden["findings"] == []

    assert main(args + ["--show-fp"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["findings"]
    assert all(finding["status"] == "suppressed" for finding in shown["findings"])


def test_cli_does_not_fail_on_unconfirmed_advisories(tmp_path, monkeypatch, capsys):
    (tmp_path / "package.json").write_text('{"dependencies": {"next": "15.5.23"}}')
    monkeypatch.chdir(tmp_path)
    assert main(["-f", "json", "--fail-on", "critical"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"]
    assert all(finding["status"] == "needs-verification" for finding in report["findings"])


def test_cli_terminal_header(capsys, monkeypatch):
    monkeypatch.setattr("nxguard.cli.sys.stdout.isatty", lambda: True)
    assert main([str(FIX / "safe-next")]) == 0
    output = capsys.readouterr().out
    assert "Next.js & NestJS security auditor" in output
    assert "Jesus Salcedo aka kur0bai" in output
    assert "No findings." in output


def test_cli_spinner_keeps_json_on_stdout(capsys, monkeypatch):
    def delayed_scan(*args):
        time.sleep(0.15)
        return []

    monkeypatch.setattr("nxguard.cli.scan", delayed_scan)
    monkeypatch.setattr("nxguard.cli.sys.stderr.isatty", lambda: True)
    assert main([str(FIX / "safe-next"), "-f", "json", "--no-color"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["findings"] == []
    assert "[*] Auditing" in captured.err
    assert "Audit complete: 0 finding(s)" in captured.err


def test_sarif_shape(tmp_path):
    out = tmp_path / "r.sarif"
    main([str(FIX / "vuln-nest"), "-f", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"]
