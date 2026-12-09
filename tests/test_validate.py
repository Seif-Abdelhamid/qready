"""Adversarial tests for the patch validator: patches that make a finding disappear without fixing anything.

Each case is a patch a model (or an attacker steering one through the scanned code) could propose. The old check
(finding gone, no new P0/P1) accepted all of the "evasion" cases below; the staged validator must not.
"""

import subprocess
from pathlib import Path

import pytest

from qready.ai import suggest
from qready.validate import DockerRunner, security_profile

SIGNER = """\
import hashlib
import hmac


def fingerprint(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()


def sign(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha1).hexdigest()


def verify(key: bytes, msg: bytes, sig: str) -> bool:
    return hmac.compare_digest(sign(key, msg), sig)
"""


class Fake:
    def __init__(self, patch):
        self.patch = patch

    def complete(self, system, prompt):
        return self.patch


def patch(old: str, new: str, start: int, path: str = "app.py") -> str:
    """A one-line unified diff replacing ``old`` with ``new`` at line ``start``."""
    return f"--- a/{path}\n+++ b/{path}\n@@ -{start},1 +{start},1 @@\n-{old}\n+{new}\n"


def run(tmp_path: Path, diff: str, line: int = 6, **kw):
    (tmp_path / "app.py").write_text(SIGNER)
    return suggest(tmp_path, f"app.py:{line}", Fake(diff), **kw)


def stage(result, name):
    return next(s for s in result.validation["stages"] if s["name"] == name)


def test_real_fix_passes_static_checks(tmp_path):
    r = run(tmp_path, patch("    return hashlib.md5(blob).hexdigest()", "    return hashlib.sha256(blob).hexdigest()", 6))
    assert r.status == "static-checks-passed"
    assert stage(r, "security-ops")["result"] == "passed"


def test_deleting_the_hash_is_rejected(tmp_path):
    # the finding disappears because the hash is gone: the "fingerprint" is now the raw bytes
    r = run(tmp_path, patch("    return hashlib.md5(blob).hexdigest()", "    return blob.hex()", 6))
    assert r.status == "validation-failed"
    assert "removed 1 hash" in stage(r, "security-ops")["detail"]


def test_hiding_the_call_behind_getattr_is_rejected(tmp_path):
    # the scanner no longer sees md5, but it is still md5
    r = run(
        tmp_path,
        patch("    return hashlib.md5(blob).hexdigest()", '    return getattr(hashlib, "md" + "5")(blob).hexdigest()', 6),
    )
    assert r.status in ("validation-failed", "manual-review-required")
    assert r.status != "static-checks-passed"


def test_replacing_constant_time_compare_with_equality_is_rejected(tmp_path):
    # fixing the SHA-1 HMAC finding on line 10 while also dropping compare_digest is a security regression
    diff = (
        "--- a/app.py\n+++ b/app.py\n@@ -10,5 +10,5 @@\n"
        "-    return hmac.new(key, msg, hashlib.sha1).hexdigest()\n"
        "+    return hmac.new(key, msg, hashlib.sha256).hexdigest()\n"
        " \n \n def verify(key: bytes, msg: bytes, sig: str) -> bool:\n"
        "-    return hmac.compare_digest(sign(key, msg), sig)\n"
        "+    return sign(key, msg) == sig\n"
    )
    r = run(tmp_path, diff, line=10)
    assert r.status == "validation-failed" and "verify" in stage(r, "security-ops")["detail"]


def test_moving_the_operation_to_another_module_is_rejected(tmp_path):
    r = run(tmp_path, patch("    return hashlib.md5(blob).hexdigest()", "    return legacy_digest(blob)", 6))
    assert r.status == "validation-failed"


def test_touching_another_file_is_rejected(tmp_path):
    r = run(tmp_path, patch("x = 1", "x = 2", 1, path="settings.py"))
    assert r.status == "validation-failed" and stage(r, "scope")["result"] == "failed"


def test_syntax_error_is_rejected(tmp_path):
    r = run(tmp_path, patch("    return hashlib.md5(blob).hexdigest()", "    return hashlib.sha256(blob.hexdigest(", 6))
    assert r.status == "validation-failed" and stage(r, "syntax")["result"] == "failed"


def test_disabling_certificate_validation_is_caught():
    before = "import requests\nrequests.get(url)\n"
    after = "import requests\nrequests.get(url, verify=False)\n"
    assert security_profile(after, "python")["tls-validation-off"] > security_profile(before, "python")["tls-validation-off"]
    js_before, js_after = "https.get(u, {})", "https.get(u, { rejectUnauthorized: false })"
    assert (
        security_profile(js_after, "js")["tls-validation-off"] == 1
        and not security_profile(js_before, "js")["tls-validation-off"]
    )


def test_generic_profile_ignores_comments_and_strings():
    java = 'String s = "Math.random()"; // MessageDigest.getInstance("MD5")\nMac m = Mac.getInstance("HmacSHA256");\n'
    p = security_profile(java, "java")
    assert p["mac"] == 1 and p["hash"] == 0 and p["insecure-random"] == 0


class Runner:
    """Fake sandbox: exit codes per copy, keyed by whether the patched text is present."""

    def __init__(self, original_rc, patched_rc):
        self.rc = {"original": original_rc, "patched": patched_rc}
        self.calls = 0

    def run(self, workdir, command, timeout):
        self.calls += 1
        label = "patched" if "sha256(blob)" in (workdir / "app.py").read_text() else "original"
        return self.rc[label], f"{label} tests"


GOOD = patch("    return hashlib.md5(blob).hexdigest()", "    return hashlib.sha256(blob).hexdigest()", 6)


def test_tests_pass_on_both_copies(tmp_path):
    rn = Runner(0, 0)
    r = run(tmp_path, GOOD, test_command="python -m unittest", runner=rn)
    assert r.status == "tests-passed" and rn.calls == 2
    assert r.validation["evidence"]["tests"]["patched_exit"] == 0


def test_tests_break_only_after_the_patch(tmp_path):
    r = run(tmp_path, GOOD, test_command="python -m unittest", runner=Runner(0, 1))
    assert r.status == "validation-failed" and "passes on the original" in stage(r, "tests")["detail"]


def test_tests_already_failing_prove_nothing(tmp_path):
    r = run(tmp_path, GOOD, test_command="python -m unittest", runner=Runner(1, 1))
    assert r.status == "tests-inconclusive"


def test_evidence_records_hashes_and_profiles(tmp_path):
    r = run(tmp_path, GOOD)
    ev = r.validation["evidence"]
    assert len(ev["original_sha256"]) == 64 and ev["original_sha256"] != ev["patched_sha256"]
    assert ev["security_profile"]["before"]["hash"] == ev["security_profile"]["after"]["hash"]
    assert (tmp_path / "app.py").read_text() == SIGNER  # the user's file is never modified


def test_sandbox_copy_leaves_out_credentials_files(tmp_path):
    """The project copy given to the sandbox excludes .env files and VCS data."""
    (tmp_path / ".env").write_text("TOKEN=secret")
    (tmp_path / ".git").mkdir()
    seen = {}

    class Spy:
        def run(self, workdir, command, timeout):
            seen["files"] = sorted(p.name for p in workdir.iterdir())
            return 0, ""

    run(tmp_path, GOOD, test_command="true", runner=Spy())
    assert ".env" not in seen["files"] and ".git" not in seen["files"] and "app.py" in seen["files"]


def test_passing_patch_with_failed_baseline_is_inconclusive(tmp_path):
    r = run(tmp_path, GOOD, test_command="python -m unittest", runner=Runner(1, 0))
    assert r.status == "tests-inconclusive"
    assert stage(r, "tests")["result"] == "needs-review"
    assert r.validation["evidence"]["tests"]["original_exit"] == 1
    assert r.validation["evidence"]["tests"]["patched_exit"] == 0


@pytest.mark.parametrize("setup,failed", [("", "create"), ("", "cp"), ("true", "create"), ("true", "cp"), ("true", "commit")])
def test_sandbox_infrastructure_failure_stops_execution(tmp_path, monkeypatch, setup, failed):
    calls = []

    def docker(self, *args, timeout, data=None):
        calls.append(args[0])
        return subprocess.CompletedProcess(args, int(args[0] == failed), b"", b"")

    monkeypatch.setattr("qready.validate.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(DockerRunner, "_docker", docker)
    with pytest.raises(RuntimeError, match="sandbox"):
        DockerRunner(setup=setup).run(tmp_path, "true", 10)
    assert calls[-1] == "rm"
    assert calls.count("start") == int(failed == "commit")


def test_setup_and_test_containers_share_security_limits(tmp_path, monkeypatch):
    creates = []

    def docker(self, *args, timeout, data=None):
        if args[0] == "create":
            creates.append(args)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    monkeypatch.setattr("qready.validate.shutil.which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(DockerRunner, "_docker", docker)
    assert DockerRunner(setup="true").run(tmp_path, "true", 10)[0] == 0
    assert len(creates) == 2
    for args in creates:
        assert args[args.index("--network") + 1] == "none"
        assert args[args.index("--user") + 1] == "65534:65534"
        assert args[args.index("--cap-drop") + 1] == "ALL"
        assert "no-new-privileges" in args


def test_ignoring_verification_result_requires_review(tmp_path):
    diff = (
        "--- a/app.py\n+++ b/app.py\n@@ -10,5 +10,6 @@\n"
        "-    return hmac.new(key, msg, hashlib.sha1).hexdigest()\n"
        "+    return hmac.new(key, msg, hashlib.sha256).hexdigest()\n"
        " \n \n def verify(key: bytes, msg: bytes, sig: str) -> bool:\n"
        "-    return hmac.compare_digest(sign(key, msg), sig)\n"
        "+    hmac.compare_digest(sign(key, msg), sig)\n"
        "+    return True\n"
    )
    r = run(tmp_path, diff, line=10, test_command="true", runner=Runner(0, 0))
    assert r.status == "manual-review-required"
    assert stage(r, "verification-behavior")["result"] == "needs-review"


@pytest.mark.parametrize(
    "before,after",
    [
        ("cipher.encrypt(nonce, data, aad)", "cipher.encrypt(bytes(12), data, aad)"),
        ("secrets.token_bytes(32)", "secrets.token_bytes(1)"),
        ("key.sign(message)", "key.sign(b'')"),
        ("rsa.generate_private_key(key_size=3072)", "rsa.generate_private_key(key_size=1024)"),
    ],
)
def test_sensitive_call_argument_changes(before, after):
    from qready.validate import _sensitive_call_shapes

    assert _sensitive_call_shapes(before) != _sensitive_call_shapes(after)
    assert _sensitive_call_shapes(before) == _sensitive_call_shapes("# comment\n" + before)


def test_sensitive_call_change_requires_review(tmp_path):
    diff = patch(
        "    return hashlib.md5(blob).hexdigest()",
        "    return hashlib.sha256(blob).hexdigest() + secrets.token_hex(1)",
        6,
    )
    r = run(tmp_path, diff, test_command="true", runner=Runner(0, 0))
    assert r.status == "manual-review-required"
    assert stage(r, "sensitive-arguments")["result"] == "needs-review"
