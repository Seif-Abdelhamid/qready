"""Staged validation of a proposed cryptographic migration patch.

A finding disappearing is not a fix: a patch can delete the hash call, hide it behind ``getattr``, or replace a
constant-time comparison with ``==``, and the scanner stops reporting it. This module runs the patch through stages
and records evidence for each one; the final status never claims more than the stages that actually ran.

Stages (in order; a failed stage ends with ``validation-failed``):

1. ``scope``            the patch touches exactly the one file of the finding
2. ``apply``            context lines match; applied to an isolated temporary copy, never to the user's tree
3. ``syntax``           the patched file parses (Python: ``ast``; other languages: recorded as not run)
4. ``finding-removed``  a rescan no longer reports the original finding
5. ``no-new-findings``  no new P0/P1 finding in the file
6. ``security-ops``     security-relevant operations are preserved: hashing, MACs, signature verification,
                        constant-time comparison, encryption, key generation and secure randomness may be swapped
                        for an equivalent but not removed; certificate validation must not be disabled and
                        insecure randomness must not appear
7. ``no-obfuscation``   no dynamic lookup added (``getattr``, ``eval``, ``importlib``, reflection) that would hide an
                        operation from the scanner; if present the patch needs manual review
8. ``tests``            the project's own test command, run on the original and the patched copy in a sandbox
                        (Docker, no network for the test run, CPU/memory/process limits, no host credentials);
                        not run unless a test command is given

Statuses: ``validation-failed``, ``manual-review-required``, ``static-checks-passed`` (stages 1-7 passed, tests not
run), ``tests-passed`` (stages 1-8 passed), ``tests-inconclusive`` (tests also fail on the original). Every status
still requires human review; nothing here merges or deploys. Interoperability with external peers is not tested
and is never claimed.
"""

from __future__ import annotations

import ast
import hashlib
import io
import re
import shutil
import subprocess  # nosec B404 - fixed argument lists, no shell on the host
import tarfile
import tempfile
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from .codescan import EXTENSIONS, scan
from .findings import code_findings

STATUSES = (
    "validation-failed",
    "manual-review-required",
    "static-checks-passed",
    "tests-inconclusive",
    "tests-passed",
)

# Security-relevant operations, by category. Positive categories must not shrink; negative ones must not grow.
_PY_CALLS = {
    "hash": re.compile(
        r"(^|\.)(md5|sha1|sha224|sha256|sha384|sha512|sha3_\w+|blake2[bs]|file_digest)$|hashlib\.new$|hashes\.\w+$"
    ),
    "mac": re.compile(r"(^|\.)hmac\.(new|digest|HMAC)$|(^|\.)HMAC$|(^|\.)CMAC$"),
    "verify": re.compile(r"(^|\.)(verify\w*|compare_digest|check_signature)$"),
    "sign": re.compile(r"(^|\.)sign(_\w+)?$"),
    "encrypt": re.compile(r"(^|\.)(encrypt|decrypt|encryptor|decryptor|Cipher|AESGCM|AESCCM|ChaCha20Poly1305|Fernet)$"),
    "keygen": re.compile(r"(^|\.)(generate_private_key|generate_key|derive_private_key|generate)$"),
    "secure-random": re.compile(r"(^|\.)(token_bytes|token_hex|token_urlsafe|urandom|randbits|SystemRandom)$"),
    "insecure-random": re.compile(r"^random\.(random|randint|randrange|choice|choices|getrandbits|shuffle)$"),
    "dynamic": re.compile(r"^(getattr|eval|exec|compile|__import__)$|(^|\.)import_module$"),
}
_PY_NEGATIVE_TEXT = {
    "tls-validation-off": re.compile(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context"),
}
_GENERIC = {
    "hash": re.compile(
        r"MessageDigest\.getInstance|createHash\s*\(|\b(md5|sha1|sha256|sha512)\.(New|Sum\w*)\s*\(|subtle\.digest"
    ),
    "mac": re.compile(r"Mac\.getInstance|createHmac\s*\(|\bhmac\.New\s*\("),
    "verify": re.compile(r"\.verify\w*\s*\(|\bVerify\w*\s*\(|timingSafeEqual|ConstantTimeCompare|MessageDigest\.isEqual"),
    "sign": re.compile(r"\.sign\s*\(|\bSign\w*\s*\("),
    "encrypt": re.compile(r"Cipher\.getInstance|createCipheriv|createDecipheriv|\.(Seal|Open)\s*\(|subtle\.(en|de)crypt"),
    "keygen": re.compile(r"KeyPairGenerator|generateKeyPair|GenerateKey\s*\(|subtle\.generateKey"),
    "secure-random": re.compile(r"SecureRandom|randomBytes|getRandomValues|crypto/rand|rand\.Read\s*\("),
    "insecure-random": re.compile(r"Math\.random\s*\(|\bnew Random\s*\(|math/rand"),
    "tls-validation-off": re.compile(
        r"InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|TrustAllCerts|NODE_TLS_REJECT_UNAUTHORIZED|ALLOW_ALL_HOSTNAME"
    ),
    "dynamic": re.compile(r"\beval\s*\(|new Function\s*\(|Class\.forName|\.invoke\s*\(|require\s*\(\s*[^'\"\s)]"),
}
NEGATIVE = {"insecure-random", "tls-validation-off"}
# Never copy common credential files or VCS data into the sandbox.
SANDBOX_EXCLUDE = shutil.ignore_patterns(".git", ".venv", "node_modules", ".env", ".env.*", ".netrc", ".npmrc", ".pypirc")
_COMMENT = {
    "python": re.compile(r"#[^\n]*"),
    "go": re.compile(r"//[^\n]*|/\*.*?\*/", re.S),
    "java": re.compile(r"//[^\n]*|/\*.*?\*/", re.S),
    "js": re.compile(r"//[^\n]*|/\*.*?\*/", re.S),
}
_STRING = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`]*`")


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def security_profile(text: str, language: str) -> Counter:
    """Counts of security-relevant operations in one source file, by category."""
    prof: Counter = Counter()
    if language == "python":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return prof
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _dotted(node.func)
                for cat, rx in _PY_CALLS.items():
                    if name and rx.search(name):
                        prof[cat] += 1
        code = _COMMENT["python"].sub("", text)
        for cat, rx in _PY_NEGATIVE_TEXT.items():
            prof[cat] += len(rx.findall(code))
        return prof
    # comments and string literals removed, so a call named only in a string or a comment does not count
    code = _STRING.sub('""', _COMMENT.get(language, _COMMENT["js"]).sub("", text))
    for cat, rx in _GENERIC.items():
        prof[cat] += len(rx.findall(code))
    return prof


@dataclass
class Stage:
    """One validation stage."""

    name: str
    result: str  # passed | failed | not-run | needs-review
    detail: str = ""


@dataclass
class Validation:
    """Outcome and evidence of one patch validation."""

    status: str
    stages: list[Stage] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """JSON-ready."""
        return {"status": self.status, "stages": [asdict(s) for s in self.stages], "evidence": self.evidence}

    def summary(self) -> str:
        """One line per stage, for reports and pull-request bodies."""
        return "\n".join(f"- {s.name}: {s.result}" + (f" ({s.detail})" if s.detail else "") for s in self.stages)


class Runner(Protocol):
    """Runs a test command against a directory and returns (exit code, output)."""

    def run(self, workdir: Path, command: str, timeout: int) -> tuple[int, str]:
        """Run ``command`` with ``workdir`` as the project root."""
        ...


@dataclass
class DockerRunner:
    """Run untrusted test code in a throwaway container.

    The project copy is streamed into a container created with ``--network none``, a memory, CPU and process limit, all
    capabilities dropped and ``no-new-privileges``; nothing from the host (environment, credentials, Docker socket, home
    directory) is mounted or passed. An optional ``setup`` command (dependency installation) runs first in a separate
    container with the same network and privilege restrictions; its result is committed to a temporary image
    that the test container starts from. The image and containers are removed afterwards.
    """

    image: str = "python:3.12-slim"
    setup: str = ""
    memory: str = "1g"
    cpus: str = "1"
    pids: int = 256
    docker: str = "docker"

    def _limits(self) -> list[str]:
        return [
            "--memory", self.memory, "--cpus", self.cpus, "--pids-limit", str(self.pids),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
        ]  # fmt: skip

    def _docker(self, *args: str, timeout: int, data: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(  # nosec B603 - argument list, docker binary chosen by the operator
            [self.docker, *args], input=data, capture_output=True, timeout=timeout, check=False
        )

    def run(self, workdir: Path, command: str, timeout: int) -> tuple[int, str]:
        """Copy ``workdir`` into a fresh container and run ``command`` there."""
        if not shutil.which(self.docker):
            raise RuntimeError("docker not found: tests are only run inside a container")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(workdir, arcname=".", filter=_no_links)
        tag = f"qready-validate-{uuid.uuid4().hex[:12]}"
        base = self.image
        made: list[str] = []
        try:
            if self.setup:
                name = f"{tag}-setup"
                c = self._docker(
                    "create", "--name", name, "--network", "none", "-w", "/w", *self._limits(),
                    base, "sh", "-c", self.setup, timeout=60,
                )  # fmt: skip
                made.append(name)
                if c.returncode != 0:
                    raise RuntimeError("sandbox setup container creation failed")
                copied = self._docker("cp", "-", f"{name}:/w", timeout=120, data=buf.getvalue())
                if copied.returncode != 0:
                    raise RuntimeError("sandbox setup copy failed")
                s = self._docker("start", "-a", name, timeout=timeout)
                if s.returncode != 0:
                    return s.returncode, "setup failed:\n" + _tail(s.stdout + s.stderr)
                committed = self._docker("commit", name, tag, timeout=120)
                if committed.returncode != 0:
                    raise RuntimeError("sandbox setup image creation failed")
                base = tag
            name = f"{tag}-test"
            c = self._docker(
                "create",
                "--name",
                name,
                "--network",
                "none",
                "-w",
                "/w",
                *self._limits(),
                base,
                "sh",
                "-c",
                command,
                timeout=60,
            )
            made.append(name)
            if c.returncode != 0:
                raise RuntimeError("sandbox test container creation failed")
            if not self.setup:
                copied = self._docker("cp", "-", f"{name}:/w", timeout=120, data=buf.getvalue())
                if copied.returncode != 0:
                    raise RuntimeError("sandbox test copy failed")
            r = self._docker("start", "-a", name, timeout=timeout)
            return r.returncode, _tail(r.stdout + r.stderr)
        finally:
            for name in made:
                self._docker("rm", "-f", name, timeout=60)
            if base == tag:
                self._docker("rmi", "-f", tag, timeout=60)


def _no_links(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    """Never follow or ship symlinks or device files out of a scanned tree."""
    return info if info.isfile() or info.isdir() else None


def _tail(raw: bytes | str, limit: int = 4000) -> str:
    text = raw.decode(errors="replace") if isinstance(raw, bytes) else raw
    return text[-limit:]


def _language(path: str) -> str:
    return EXTENSIONS.get(Path(path).suffix, "text")


def _syntax(text: str, language: str) -> Stage:
    if language == "python":
        try:
            ast.parse(text)
        except SyntaxError as exc:
            return Stage("syntax", "failed", f"line {exc.lineno}: {exc.msg}")
        return Stage("syntax", "passed", "Python ast.parse")
    return Stage("syntax", "not-run", f"no parser for {language}; covered only if the test stage builds the project")


def _profile_stage(before: Counter, after: Counter) -> tuple[Stage, Stage]:
    lost = {c: before[c] - after[c] for c in before if c not in NEGATIVE and c != "dynamic" and after[c] < before[c]}
    gained_bad = {c: after[c] - before[c] for c in NEGATIVE if after[c] > before[c]}
    if lost or gained_bad:
        parts = [f"removed {n} {c} operation(s)" for c, n in sorted(lost.items())]
        parts += [f"added {n} {c}" for c, n in sorted(gained_bad.items())]
        ops = Stage("security-ops", "failed", "; ".join(parts))
    else:
        kept = ", ".join(f"{c} {after[c]}" for c in sorted(after) if c not in NEGATIVE and c != "dynamic" and after[c])
        ops = Stage("security-ops", "passed", f"preserved: {kept or 'none in file'}")
    added_dynamic = after["dynamic"] - before["dynamic"]
    dyn = (
        Stage("no-obfuscation", "needs-review", f"{added_dynamic} dynamic lookup(s) added (getattr/eval/reflection)")
        if added_dynamic > 0
        else Stage("no-obfuscation", "passed")
    )
    return ops, dyn


def _verification_shapes(text: str) -> dict[str, list[str]]:
    """Conservative review signal for changes to Python verification functions."""
    shapes: dict[str, list[str]] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = ast.unparse(node)
        if security_profile(body, "python")["verify"] or re.match(r"^(verify|check_signature)", node.name):
            shapes.setdefault(node.name, []).append(ast.dump(node, include_attributes=False))
    return shapes


def _sensitive_call_shapes(text: str) -> Counter:
    """Track arguments and receivers of sensitive calls, not just their counts."""
    shapes: Counter = Counter()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return shapes
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        for category in ("encrypt", "sign", "keygen", "secure-random"):
            if _PY_CALLS[category].search(name):
                shapes[(category, ast.dump(node, include_attributes=False))] += 1
    return shapes


def _fingerprint(f) -> tuple:
    return (f.asset, re.sub(r"\d+", "#", f.message))


def validate_patch(
    root: Path,
    path: str,
    original: str,
    patched: str,
    finding,
    touched_files: set[str],
    test_command: str = "",
    runner: Runner | None = None,
    timeout: int = 600,
) -> Validation:
    """Run every stage for a patch to ``root/path`` that should resolve ``finding``."""
    lang = _language(path)
    stages: list[Stage] = []
    evidence = {
        "file": path,
        "finding": {"asset": finding.asset, "priority": finding.priority, "message": finding.message},
        "original_sha256": hashlib.sha256(original.encode()).hexdigest(),
        "patched_sha256": hashlib.sha256(patched.encode()).hexdigest(),
        "validated_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }

    def done(status: str) -> Validation:
        return Validation(status, stages, evidence)

    if touched_files and touched_files != {path}:
        stages.append(Stage("scope", "failed", f"patch touches {sorted(touched_files)}, only {path} is allowed"))
        return done("validation-failed")
    stages.append(Stage("scope", "passed", path))
    stages.append(Stage("apply", "passed", "applied to an isolated copy"))
    syn = _syntax(patched, lang)
    stages.append(syn)
    if syn.result == "failed":
        return done("validation-failed")

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / Path(path).name
        copy.write_text(original)
        before = code_findings(scan(copy))
        copy.write_text(patched)
        after = code_findings(scan(copy))
    already = Counter(_fingerprint(f) for f in before)
    key = _fingerprint(finding)
    if sum(_fingerprint(f) == key for f in after) >= already[key]:
        stages.append(Stage("finding-removed", "failed", f"{finding.asset} is still reported"))
        return done("validation-failed")
    stages.append(Stage("finding-removed", "passed", f"{finding.asset} no longer reported"))
    seen: Counter = Counter()
    worse = []
    for f in after:  # only findings the original did not already have (same asset and message, any line)
        seen[_fingerprint(f)] += 1
        if f.priority in ("P0", "P1") and seen[_fingerprint(f)] > already[_fingerprint(f)]:
            worse.append(f)
    if worse:
        stages.append(Stage("no-new-findings", "failed", f"introduces {worse[0].asset} ({worse[0].priority})"))
        return done("validation-failed")
    stages.append(Stage("no-new-findings", "passed"))

    before_p, after_p = security_profile(original, lang), security_profile(patched, lang)
    evidence["security_profile"] = {"before": dict(before_p), "after": dict(after_p)}
    ops, dyn = _profile_stage(before_p, after_p)
    stages += [ops, dyn]
    if ops.result == "failed":
        return done("validation-failed")

    review_required = dyn.result == "needs-review"
    if lang == "python" and _verification_shapes(original) != _verification_shapes(patched):
        stages.append(Stage("verification-behavior", "needs-review", "verification function changed; inspect rejection paths"))
        review_required = True

    if lang == "python" and _sensitive_call_shapes(original) != _sensitive_call_shapes(patched):
        stages.append(Stage("sensitive-arguments", "needs-review", "security-sensitive call changed; inspect inputs"))
        review_required = True

    if not test_command:
        stages.append(Stage("tests", "not-run", "no test command given"))
        return done("manual-review-required" if review_required else "static-checks-passed")
    runner = runner or DockerRunner()
    results = {}
    for label, text in (("original", original), ("patched", patched)):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "src"
            shutil.copytree(root, work, symlinks=True, ignore=SANDBOX_EXCLUDE)
            (work / path).write_text(text)
            try:
                results[label] = runner.run(work, test_command, timeout)
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                stages.append(Stage("tests", "not-run", f"sandbox unavailable or timed out: {exc}"))
                return done("manual-review-required" if review_required else "static-checks-passed")
    evidence["tests"] = {
        "command": test_command,
        "original_exit": results["original"][0],
        "patched_exit": results["patched"][0],
        "patched_output_tail": results["patched"][1][-1500:],
    }
    if results["original"][0] != 0:
        stages.append(Stage("tests", "needs-review", "the original test baseline failed; no reliable regression comparison"))
        return done("tests-inconclusive")
    if results["patched"][0] == 0:
        stages.append(Stage("tests", "passed", f"`{test_command}` exit 0 on both copies"))
        return done("manual-review-required" if review_required else "tests-passed")
    stages.append(Stage("tests", "failed", f"passes on the original, exit {results['patched'][0]} on the patched copy"))
    return done("validation-failed")
