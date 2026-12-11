import json

import pytest

from nxguard.ai import review_findings
from nxguard.models import Finding, Severity


def _finding() -> Finding:
    return Finding(
        "NXT005", "Unsanitised HTML", Severity.HIGH, "medium", "app/page.tsx", 2,
        "Non-literal HTML is injected into the DOM.",
        "Sanitise the HTML before rendering.",
    )


def _completion(content: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


def test_groq_ai_review_enriches_findings_with_nearby_source(tmp_path, monkeypatch):
    source = tmp_path / "app/page.tsx"
    source.parent.mkdir()
    source.write_text("const html = '<p>safe</p>';\n<div>{html}</div>\n")
    finding = _finding()
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return exc_type is None and exc_value is None and traceback is None

        def read(self):
            return _completion(json.dumps({
                "reviews": [{
                    "index": 0,
                    "verdict": "likely_false_positive",
                    "analysis": "The value is a static literal.",
                    "recommendation": "Confirm the value cannot become user-controlled.",
                }]
            }))

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["user_agent"] = request.get_header("User-agent")
        captured["payload"] = json.loads(request.data)
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("nxguard.ai.urlopen", fake_urlopen)
    review_findings([finding], tmp_path, "groq", "test-model")

    assert captured["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert captured["authorization"] == "Bearer test-key"
    assert captured["user_agent"] == "nxguard/0.1.0"
    assert captured["payload"]["model"] == "test-model"
    context = json.loads(captured["payload"]["messages"][1]["content"])["findings"][0]["code_context"]
    assert "1: const html = '<p>safe</p>';" in context
    assert finding.ai_verdict == "likely_false_positive"
    assert finding.ai_analysis == "The value is a static literal."
    assert finding.to_dict()["ai_recommendation"] == "Confirm the value cannot become user-controlled."
    assert finding.status == "suppressed"


def test_ai_context_includes_imports_and_sanitized_local_before_sink(tmp_path, monkeypatch):
    source = tmp_path / "app/page.tsx"
    source.parent.mkdir()
    source.write_text(
        'import DOMPurify from "dompurify";\n'
        + "\n".join(f"const unrelated{i} = {i};" for i in range(220))
        + "\nexport default function Page() {\n"
        + "  const cleanBio = DOMPurify.sanitize(bio);\n"
        + "  return <div dangerouslySetInnerHTML={{ __html: cleanBio }} />;\n"
        + "}\n"
    )
    finding = _finding()
    finding.line = 224
    monkeypatch.setenv("GROQ_API_KEY", "test-key")

    def fake_urlopen(request, timeout):
        payload = json.loads(request.data)
        context = json.loads(payload["messages"][1]["content"])["findings"][0]["code_context"]
        assert 'import DOMPurify from "dompurify"' in context
        assert "DOMPurify.sanitize(bio)" in context
        return _ResponseWith(_completion(json.dumps({
            "reviews": [{
                "index": 0,
                "verdict": "inconclusive",
                "analysis": "The provided evidence is incomplete.",
                "recommendation": "Review the full data flow.",
            }]
        })))

    monkeypatch.setattr("nxguard.ai.urlopen", fake_urlopen)
    review_findings([finding], tmp_path, "groq")
    assert finding.status == "needs-verification"


def test_ollama_review_uses_configured_host_without_api_key(monkeypatch, tmp_path):
    monkeypatch.setenv("OLLAMA_HOST", "http://ollama.example/v1")
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    def fake_urlopen(request, timeout):
        assert request.full_url == "http://ollama.example/v1/chat/completions"
        assert request.get_header("Authorization") is None
        assert timeout == 90
        return _ResponseWith(_completion('{"reviews":[]}'))

    monkeypatch.setattr("nxguard.ai.urlopen", fake_urlopen)

    with pytest.raises(ValueError, match="did not review every finding"):
        review_findings([_finding()], tmp_path, "ollama")


def test_ollama_rejects_non_http_endpoint(monkeypatch, tmp_path):
    monkeypatch.setenv("OLLAMA_HOST", "file:///tmp")
    with pytest.raises(ValueError, match="HTTP or HTTPS"):
        review_findings([_finding()], tmp_path, "ollama")


class _ResponseWith:
    def __init__(self, content):
        self.content = content

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return exc_type is None and exc_value is None and traceback is None

    def read(self):
        return self.content


def test_ai_review_requires_groq_key_and_skips_empty_findings(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        review_findings([_finding()], ".", "groq")

    review_findings([], ".", "groq")


def test_ai_review_rejects_malformed_response(monkeypatch, tmp_path):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    def fake_urlopen(request, timeout):
        assert request.full_url == "https://api.groq.com/openai/v1/chat/completions"
        assert timeout == 90
        return _ResponseWith(_completion('{"reviews":[{"index":0,"verdict":[]}] }'))

    monkeypatch.setattr("nxguard.ai.urlopen", fake_urlopen)
    with pytest.raises(ValueError, match="invalid or duplicate review"):
        review_findings([_finding()], tmp_path, "groq")
