"""Find cryptographic API calls in Python, Go, Java and JavaScript/TypeScript source code.

Pattern-based on purpose: it needs no build and no language server, so it runs on any checkout in
CI. The trade-off (see README "Limitations") is that it reports call sites, not data flow: a key size
passed through a variable is reported with an unknown size, and wrapper libraries are only found
where they call a standard API in the scanned code.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .algorithms import Algo, classify_group, classify_public_key, classify_symmetric
from .pyscan import scan_python

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "__pycache__", ".tox", "target"}
MAX_BYTES = 2_000_000
EXTENSIONS = {".py": "python", ".go": "go", ".java": "java", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js"}


@dataclass(frozen=True)
class Usage:
    """One cryptographic call site."""

    path: str
    line: int
    language: str
    api: str  # the matched source text
    algo: Algo
    note: str = ""  # context, e.g. "usedforsecurity=False"
    confidence: str = "pattern"  # confirmed | pattern | inferred (see qready.pyscan)


Builder = Callable[[re.Match], Algo]


def _int(m: re.Match, group: str) -> int | None:
    v = m.groupdict().get(group)
    return int(v) if v else None


def _rsa(m: re.Match) -> Algo:
    return classify_public_key("rsa", _int(m, "bits"))


def _ec(curve_group: str = "curve") -> Builder:
    names = {"p256": "P-256", "secp256r1": "P-256", "prime256v1": "P-256", "p384": "P-384", "secp384r1": "P-384"}
    names |= {"p521": "P-521", "secp521r1": "P-521", "p-256": "P-256", "p-384": "P-384", "p-521": "P-521"}

    def build(m: re.Match) -> Algo:
        raw = (m.groupdict().get(curve_group) or "").lower()
        return classify_public_key("ec", None, names.get(raw, raw.upper() or "unknown"))

    return build


def _const(fn: Callable[[], Algo]) -> Builder:
    return lambda _m: fn()


def _sym(key: str) -> Builder:
    return _const(lambda: classify_symmetric(key))


def _pk(alg: str) -> Builder:
    return _const(lambda: classify_public_key(alg))


def _grp(name: str) -> Builder:
    return _const(lambda: classify_group(name))


def _java_kpg(m: re.Match) -> Algo:
    alg = m.group("alg").upper().replace("_", "-")
    if alg in ("RSA", "RSASSA-PSS"):
        return classify_public_key("rsa")
    if alg in ("EC", "ECDSA"):
        return classify_public_key("ec")
    if alg in ("ED25519", "EDDSA"):
        return classify_public_key("ed25519")
    if alg in ("X25519", "XDH", "ECDH"):
        return classify_group("x25519")
    if alg.startswith(("ML-KEM", "ML-DSA")):
        return classify_public_key(alg if alg[-2:].isdigit() else alg + "-768" if "KEM" in alg else alg + "-65")
    if alg in ("DH", "DIFFIEHELLMAN"):
        return classify_group("DH2048")
    return classify_public_key(m.group("alg"))


def _java_sig(m: re.Match) -> Algo:
    alg = m.group("alg").upper()
    if alg.startswith(("SHA1WITH", "MD5WITH")):
        return classify_symmetric("sha1" if alg.startswith("SHA1") else "md5")
    if "RSA" in alg:
        return classify_public_key("rsa")
    if "ECDSA" in alg:
        return classify_public_key("ec")
    if alg in ("ED25519", "EDDSA"):
        return classify_public_key("ed25519")
    return classify_public_key(alg)


def _java_digest(m: re.Match) -> Algo:
    alg = m.group("alg").upper().replace("-", "")
    return classify_symmetric({"MD5": "md5", "SHA1": "sha1", "SHA": "sha1"}.get(alg, "sha256"))


def _js_subtle(m: re.Match) -> Algo:
    alg = m.group("alg").upper()
    if alg.startswith("RSA"):
        return classify_public_key("rsa", _int(m, "bits"))
    if alg == "ECDH":
        return classify_group((m.groupdict().get("curve") or "P-256").replace("-", "").lower().replace("p", "secp") + "r1")
    if alg == "X25519":
        return classify_group("x25519")
    if alg == "ED25519":
        return classify_public_key("ed25519")
    return _ec()(m)


B = r"\s*"
RULES: dict[str, list[tuple[re.Pattern[str], Builder]]] = {
    "python": [
        (re.compile(r"hashlib\.(?:md5|new\(\s*['\"]md5['\"])"), _sym("md5")),
        (re.compile(r"hashlib\.(?:sha1|new\(\s*['\"]sha1['\"])"), _sym("sha1")),
        (re.compile(r"rsa\.generate_private_key\((?:[^)]*key_size" + B + r"=" + B + r"(?P<bits>\d+))?"), _rsa),
        (re.compile(r"RSA\.generate\(" + B + r"(?P<bits>\d+)?"), _rsa),
        (re.compile(r"ec\.generate_private_key\(\s*(?:curve\s*=\s*)?(?:ec\.(?P<curve>SECP\d+R1))?"), _ec()),
        (re.compile(r"ECC\.generate\(" + B + r"curve" + B + "=" + B + r"['\"](?P<curve>[\w-]+)['\"]"), _ec()),
        (re.compile(r"Ed25519PrivateKey\.generate\("), _pk("ed25519")),
        (re.compile(r"X25519PrivateKey\.generate\("), _grp("x25519")),
        (
            re.compile(r"dsa\.generate_private_key\((?:[^)]*key_size\s*=\s*(?P<bits>\d+))?"),
            lambda m: classify_public_key("dsa", _int(m, "bits")),
        ),
        (re.compile(r"\bec\.ECDSA\("), _pk("ec")),
        (re.compile(r"\bpadding\.(?:PKCS1v15|PSS|OAEP)\("), _pk("rsa")),
        (re.compile(r"\bhashes\.SHA1\b"), _sym("sha1")),
        (re.compile(r"\bhashes\.MD5\b"), _sym("md5")),
        (re.compile(r"\bdh\.generate_parameters\("), _grp("DH2048")),
        (re.compile(r"\bec\.ECDH\("), _grp("secp256r1")),
        (re.compile(r"\bDES3\.new\("), _sym("3des")),
        (re.compile(r"\bDES\.new\("), _sym("des")),
        (re.compile(r"\bARC4\.new\("), _sym("rc4")),
    ],
    "go": [
        (re.compile(r"rsa\.GenerateKey\([^,]+," + B + r"(?P<bits>\d+)?"), _rsa),
        (re.compile(r"ecdsa\.GenerateKey\(" + B + r"elliptic\.(?P<curve>P\d+)\(\)"), _ec()),
        (re.compile(r"ecdh\.(?P<curve>P\d+)\(\)"), lambda m: classify_group("secp" + m.group("curve")[1:] + "r1")),
        (re.compile(r"ecdh\.X25519\(\)"), _grp("x25519")),
        (re.compile(r"ed25519\.GenerateKey\("), _pk("ed25519")),
        (re.compile(r"\brsa\.(?:SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|EncryptOAEP|DecryptOAEP)\("), _pk("rsa")),
        (re.compile(r"\becdsa\.(?:Sign|Verify|SignASN1|VerifyASN1)\("), _pk("ec")),
        (re.compile(r"\bed25519\.(?:Sign|Verify)\("), _pk("ed25519")),
        (re.compile(r"\bmd5\.(?:New|Sum)\("), _sym("md5")),
        (re.compile(r"\bsha1\.(?:New|Sum)\("), _sym("sha1")),
        (re.compile(r"mlkem\.GenerateKey(?P<n>768|1024)\("), lambda m: classify_group("MLKEM" + m.group("n"))),
        (re.compile(r"tls\.X25519MLKEM768\b"), _grp("X25519MLKEM768")),
        (re.compile(r"\bdes\.NewTripleDESCipher\("), _sym("3des")),
        (re.compile(r"\bdes\.NewCipher\("), _sym("des")),
        (re.compile(r"\brc4\.NewCipher\("), _sym("rc4")),
    ],
    "java": [
        (re.compile(r"KeyPairGenerator\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_kpg),
        (re.compile(r"KeyAgreement\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_kpg),
        (re.compile(r"Signature\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_sig),
        (re.compile(r"MessageDigest\.getInstance\(" + B + r"\"(?P<alg>MD5|SHA-?1|SHA)\""), _java_digest),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"(?:DES|DESede)[/\"]"), _sym("des")),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"RC4[/\"]"), _sym("rc4")),
    ],
    "js": [
        (
            re.compile(
                r"generateKeyPair(?:Sync)?\(" + B + r"['\"]rsa['\"](?:[^)]*modulusLength" + B + r":" + B + r"(?P<bits>\d+))?"
            ),
            _rsa,
        ),
        (
            re.compile(
                r"generateKeyPair(?:Sync)?\(" + B + r"['\"]ec['\"](?:[^)]*namedCurve" + B + r":" + B + r"['\"](?P<curve>[\w-]+))?"
            ),
            _ec(),
        ),
        (re.compile(r"generateKeyPair(?:Sync)?\(" + B + r"['\"]ed25519['\"]"), _pk("ed25519")),
        (re.compile(r"createHash\(" + B + r"['\"]md5['\"]"), _sym("md5")),
        (re.compile(r"createHash\(" + B + r"['\"]sha1['\"]"), _sym("sha1")),
        (re.compile(r"createECDH\(" + B + r"['\"](?P<curve>[\w-]+)['\"]"), lambda m: classify_group(m.group("curve"))),
        (
            re.compile(
                r"subtle\.generateKey\("
                + B
                + r"\{[^}]*name"
                + B
                + r":"
                + B
                + r"['\"](?P<alg>RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|X25519|Ed25519)['\"]"
                r"(?:[^}]*modulusLength"
                + B
                + r":"
                + B
                + r"(?P<bits>\d+))?(?:[^}]*namedCurve"
                + B
                + r":"
                + B
                + r"['\"](?P<curve>[\w-]+))?"
            ),
            _js_subtle,
        ),
        (re.compile(r"createCipheriv\(" + B + r"['\"]des-ede3"), _sym("3des")),
        (re.compile(r"createCipheriv\(" + B + r"['\"]des(?!-ede)"), _sym("des")),
        (re.compile(r"createCipheriv\(" + B + r"['\"]rc4"), _sym("rc4")),
    ],
}

COMMENT = {"python": "#", "go": "//", "java": "//", "js": "//"}
# Python 3.9+ hashlib flag: the caller declares the hash is not used for security (checksums, cache keys)
NON_SECURITY = re.compile(r"usedforsecurity\s*=\s*False")


def iter_files(root: Path) -> Iterator[tuple[Path, str]]:
    """Source files under ``root`` (no symlinks, skip vendored/build dirs and huge files)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            lang = EXTENSIONS.get(Path(name).suffix)
            p = Path(dirpath) / name
            if lang and not p.is_symlink() and p.stat().st_size <= MAX_BYTES:
                yield p, lang


def scan_text(text: str, language: str, path: str = "<memory>") -> list[Usage]:
    """Every crypto call site in one file's text (Python via its syntax tree, other languages via patterns)."""
    if language == "python":
        tree_hits = scan_python(text, path)
        if tree_hits is not None:
            return [Usage(path, line, language, api, algo, note, conf) for line, api, algo, conf, note in tree_hits]
    found = []
    marker = COMMENT[language]
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith((marker, "*", "/*")):
            continue
        hits = [(m.start(), m, build) for pattern, build in RULES[language] for m in pattern.finditer(line)]
        note = "usedforsecurity=False" if language == "python" and NON_SECURITY.search(line) else ""
        for _, m, build in sorted(hits, key=lambda h: h[0]):
            found.append(Usage(path, lineno, language, m.group(0).strip()[:120], build(m), note))
    return found


def scan(root: str | Path) -> list[Usage]:
    """Scan a file or a directory tree."""
    root = Path(root)
    files = [(root, EXTENSIONS[root.suffix])] if root.is_file() and root.suffix in EXTENSIONS else iter_files(root)
    out: list[Usage] = []
    for path, lang in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        out.extend(scan_text(text, lang, rel))
    return out
