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
    assert result.status == "validated" and "MD5" in result.reason
    assert (tmp_path / "app.py").read_text() == CODE  # the user's file is never modified


def test_suggest_rejects_other_files_and_ineffective_or_worse_patches(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    other = GOOD.replace("a/app.py", "a/other.py").replace("b/app.py", "b/other.py")
    assert suggest(tmp_path, "app.py:7", provider=Fake(other)).status == "rejected"
    noop = GOOD.replace("sha256", "md5")
    r = suggest(tmp_path, "app.py:7", provider=Fake(noop))
    assert r.status == "rejected" and "still" in r.reason
    worse = GOOD.replace("hashlib.sha256(blob)", "hashlib.sha1(blob)")
    assert suggest(tmp_path, "app.py:7", provider=Fake(worse)).status == "rejected"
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
