"""qready.ai: redaction, minimal-context prompts, and deterministic validation of AI-proposed patches (no network)."""

import json

import pytest

from qready import cli
from qready.ai import AnthropicProvider, apply_unified_diff, build_request, redact, suggest

CODE = """\
import hashlib

API_TOKEN = "sk-live-0123456789abcdef0123456789abcdef"


def fingerprint(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()
"""

GOOD = """\
--- a/app.py
+++ b/app.py
@@ -6,2 +6,2 @@
 def fingerprint(blob: bytes) -> str:
-    return hashlib.md5(blob).hexdigest()
+    return hashlib.sha256(blob).hexdigest()
"""


class Fake:
    """A provider that returns a fixed answer and records what it was sent."""

    def __init__(self, answer):
        self.answer = answer
        self.sent = None

    def complete(self, system, prompt):
        self.sent = (system, prompt)
        return self.answer


def test_redaction():
    text = (
        'password = "hunter2"\nAPI_TOKEN = "sk-live-0123456789abcdef0123456789abcdef"\nAKIAABCDEFGHIJKLMNOP\n'
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nx = 1\n"
    )
    out = redact(text)
    for secret in ("hunter2", "sk-live-0123", "AKIAABCDEFGHIJKLMNOP", "MIIEvQIBADAN"):
        assert secret not in out
    assert "x = 1" in out and out.count("\n") == text.count("\n")  # line numbers preserved


def test_request_is_minimal_and_marks_code_untrusted(tmp_path):
    (tmp_path / "app.py").write_text(CODE + "\n" * 50 + "SECRET_LATER = 'unrelated'\n")
    system, prompt = build_request(tmp_path, "app.py:7", "MD5", "MD5 in use")
    assert "untrusted" in system.lower() and "unified diff" in system.lower()
    assert "hashlib.md5" in prompt and "SECRET_LATER" not in prompt  # only the window around the finding
    assert "sk-live" not in prompt


def test_apply_unified_diff_checks_context():
    assert "sha256" in apply_unified_diff(CODE, GOOD)
    with pytest.raises(ValueError, match="context"):
        apply_unified_diff(CODE.replace("md5", "sha1"), GOOD)


def test_suggest_accepts_a_patch_that_removes_the_finding(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    result = suggest(tmp_path, "app.py:7", provider=Fake(GOOD))
    assert result.status == "static-checks-passed" and "MD5" in result.reason
    stages = {st["name"]: st["result"] for st in result.validation["stages"]}
    assert stages["security-ops"] == "passed" and stages["tests"] == "not-run"
    assert (tmp_path / "app.py").read_text() == CODE  # the user's file is never modified


def test_suggest_rejects_other_files_and_ineffective_or_worse_patches(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    other = GOOD.replace("a/app.py", "a/other.py").replace("b/app.py", "b/other.py")
    assert suggest(tmp_path, "app.py:7", provider=Fake(other)).status == "validation-failed"
    noop = GOOD.replace("sha256", "md5")
    r = suggest(tmp_path, "app.py:7", provider=Fake(noop))
    assert r.status == "validation-failed" and "still" in r.reason
    worse = GOOD.replace("hashlib.sha256(blob)", "hashlib.sha1(blob)")
    assert suggest(tmp_path, "app.py:7", provider=Fake(worse)).status == "validation-failed"
    assert suggest(tmp_path, "app.py:7", provider=Fake("I cannot help with that.")).status == "rejected"


def test_cli_without_key_prints_redacted_prompt(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    (tmp_path / "app.py").write_text(CODE)
    assert cli.main(["suggest", "--code", str(tmp_path), "--location", "app.py:7", "--json", str(tmp_path / "s.json")]) == 0
    out = capsys.readouterr().out
    assert "ANTHROPIC_API_KEY" in out and "hashlib.md5" in out and "sk-live" not in out
    assert json.loads((tmp_path / "s.json").read_text())["status"] == "prompt-only"


def test_cli_rejects_location_without_finding(tmp_path, capsys):
    (tmp_path / "app.py").write_text("x = 1\n")
    assert cli.main(["suggest", "--code", str(tmp_path), "--location", "app.py:1"]) == 2
    assert "no finding" in capsys.readouterr().err


def test_anthropic_provider_request_shape(monkeypatch):
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"content": [{"type": "text", "text": GOOD}]}).encode()

    def fake_urlopen(req, timeout):
        seen["url"], seen["headers"], seen["body"] = req.full_url, dict(req.header_items()), json.loads(req.data)
        return Resp()

    monkeypatch.setattr("qready.ai.urllib.request.urlopen", fake_urlopen)
    out = AnthropicProvider(api_key="test-key", model="claude-opus-5-5").complete("sys", "prompt")
    assert out == GOOD and seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["body"]["model"] == "claude-opus-5-5" and seen["body"]["system"] == "sys"
    assert seen["headers"]["X-api-key"] == "test-key"


def _fake_post(monkeypatch, replies):
    """Record every POST and answer from ``replies`` (url -> JSON body)."""
    sent = []

    class Resp:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(self.body).encode()

    def fake_urlopen(req, timeout):
        sent.append((req.full_url, dict(req.header_items()), json.loads(req.data)))
        return Resp(replies[req.full_url])

    monkeypatch.setattr("qready.ai.urllib.request.urlopen", fake_urlopen)
    return sent


FED_ENV = {
    "ANTHROPIC_FEDERATION_RULE_ID": "fdrl_test",
    "ANTHROPIC_ORGANIZATION_ID": "00000000-0000-0000-0000-000000000000",
    "ANTHROPIC_SERVICE_ACCOUNT_ID": "svac_test",
}


def test_federation_exchanges_the_oidc_token_and_uses_a_bearer_token(tmp_path, monkeypatch):
    from qready.ai import JWT_BEARER, provider_from_env

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_WORKSPACE_ID", raising=False)
    for k, v in FED_ENV.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "jwt").write_text("header.payload.sig\n")
    monkeypatch.setenv("ANTHROPIC_IDENTITY_TOKEN_FILE", str(tmp_path / "jwt"))
    sent = _fake_post(
        monkeypatch,
        {
            "https://api.anthropic.com/v1/oauth/token": {"access_token": "sk-ant-oat01-short", "token_type": "Bearer"},
            "https://api.anthropic.com/v1/messages": {"content": [{"type": "text", "text": GOOD}]},
        },
    )
    provider = provider_from_env()
    url, _, body = sent[0]
    assert url.endswith("/v1/oauth/token") and body["grant_type"] == JWT_BEARER
    assert body["assertion"] == "header.payload.sig" and body["federation_rule_id"] == "fdrl_test"
    assert body["service_account_id"] == "svac_test" and "workspace_id" not in body
    assert provider.complete("sys", "prompt") == GOOD
    _, headers, _ = sent[1]
    assert headers["Authorization"] == "Bearer sk-ant-oat01-short" and "X-api-key" not in headers


def test_api_key_wins_over_federation_and_nothing_means_prompt_only(monkeypatch):
    from qready.ai import provider_from_env

    for k, v in FED_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("ANTHROPIC_IDENTITY_TOKEN", "header.payload.sig")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    p = provider_from_env()
    assert p.api_key == "test-key" and not p.access_token  # no exchange was attempted (no fake urlopen installed)
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.delenv("ANTHROPIC_IDENTITY_TOKEN")
    assert provider_from_env() is None


def test_exchange_without_access_token_is_an_error(monkeypatch):
    from qready.ai import exchange_identity_token

    _fake_post(monkeypatch, {"https://api.anthropic.com/v1/oauth/token": {"error": "x"}})
    with pytest.raises(ValueError, match="access_token"):
        exchange_identity_token("h.p.s", "fdrl_x", "org")


def _anthropic_reply(monkeypatch, body):
    """Make the Messages API return ``body``."""

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps(body).encode()

    monkeypatch.setattr("qready.ai.urllib.request.urlopen", lambda req, timeout: Resp())


def test_refusal_and_truncation_are_rejected_not_parsed(tmp_path, monkeypatch):
    """stop_reason refusal / max_tokens never reaches patch parsing; usage is still recorded."""
    (tmp_path / "app.py").write_text(CODE)
    for stop in ("refusal", "max_tokens"):
        _anthropic_reply(monkeypatch, {"stop_reason": stop, "content": [{"type": "text", "text": GOOD}],
                                       "usage": {"input_tokens": 900, "output_tokens": 16000}})  # fmt: skip
        r = suggest(tmp_path, "app.py:7", provider=AnthropicProvider(api_key="test-key"))
        assert r.status == "rejected" and "provider error" in r.reason
        assert r.request["usage"]["input_tokens"] == 900


def test_request_metadata_and_disclosure(tmp_path, monkeypatch):
    """Each call records provider, host, model, a request hash and usage, and announces itself first."""
    (tmp_path / "app.py").write_text(CODE)
    _anthropic_reply(monkeypatch, {"stop_reason": "end_turn", "content": [{"type": "text", "text": GOOD}],
                                   "usage": {"input_tokens": 812, "output_tokens": 240}})  # fmt: skip
    notes = []
    r = suggest(tmp_path, "app.py:7", provider=AnthropicProvider(api_key="test-key"), notify=notes.append)
    assert r.status == "static-checks-passed"
    assert r.request["provider"] == "anthropic" and r.request["host"] == "api.anthropic.com"
    assert len(r.request["request_sha256"]) == 64 and r.request["usage"] == {"input_tokens": 812, "output_tokens": 240}
    assert notes and "api.anthropic.com" in notes[0] and "redacted" in notes[0]


def test_local_provider_refuses_remote_hosts_and_talks_to_ollama(monkeypatch):
    """OllamaProvider only accepts a base URL on this machine."""
    from qready.ai import OllamaProvider, ProviderError, provider_from_env

    with pytest.raises(ProviderError, match="non-local"):
        OllamaProvider("llama3.1", "http://models.example.com:11434").complete("s", "p")
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"message": {"content": GOOD}, "prompt_eval_count": 50, "eval_count": 20}).encode()

    def fake(req, timeout):
        seen["url"], seen["body"] = req.full_url, json.loads(req.data)
        return Resp()

    monkeypatch.setattr("qready.ai.urllib.request.urlopen", fake)
    p = OllamaProvider("llama3.1")
    assert p.complete("sys", "prompt") == GOOD and seen["url"] == "http://127.0.0.1:11434/api/chat"
    assert seen["body"]["messages"][0] == {"role": "system", "content": "sys"} and p.last_usage["eval_count"] == 20
    monkeypatch.setenv("QREADY_AI_PROVIDER", "ollama")
    monkeypatch.setenv("QREADY_AI_MODEL", "qwen2.5-coder")
    assert isinstance(provider_from_env(), OllamaProvider) and provider_from_env().model == "qwen2.5-coder"


def test_blank_context_line_without_its_space_still_applies():
    """Editors and models often strip the single space of a blank context line; the patch must still apply."""
    stripped = GOOD.replace("@@ -6,2 +6,2 @@\n", "@@ -5,3 +5,3 @@\n\n")
    assert "sha256" in apply_unified_diff(CODE, stripped)
