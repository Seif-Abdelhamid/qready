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

from .algorithms import (
    Algo,
    classify_group,
    classify_public_key,
    classify_symmetric,
    dh_unknown,
    ecdh_unknown,
    eddsa_unknown,
    mldsa_unknown,
    mlkem_unknown,
    xdh_unknown,
)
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


def _java_hmac(m: re.Match) -> Algo:
    return classify_symmetric("md5" if m.group("h") == "MD5" else "sha1")


def _java_kpg(m: re.Match) -> Algo:
    alg = m.group("alg").upper().replace("_", "-")
    if alg in ("RSA", "RSASSA-PSS"):
        return classify_public_key("rsa")
    if alg in ("EC", "ECDSA"):
        return classify_public_key("ec")
    if alg == "ED25519":
        return classify_public_key("ed25519")
    if alg == "ED448":
        return classify_public_key("ed448")
    if alg == "EDDSA":
        return eddsa_unknown()
    if alg in ("X25519", "X448"):
        return classify_group(alg.lower())
    if alg == "XDH":
        return xdh_unknown()
    if alg == "ECDH":
        return ecdh_unknown()
    if alg.startswith(("ML-KEM", "ML-DSA")):
        return classify_public_key(alg if alg[-2:].isdigit() else alg + "-768" if "KEM" in alg else alg + "-65")
    if alg in ("DH", "DIFFIEHELLMAN"):
        return dh_unknown()  # the group size is chosen elsewhere; do not guess it
    return classify_public_key(m.group("alg"))


def _java_sig(m: re.Match) -> Algo:
    alg = m.group("alg").upper()
    if alg.startswith(("SHA1WITH", "MD5WITH")):
        return classify_symmetric("sha1" if alg.startswith("SHA1") else "md5")
    if "RSA" in alg:
        return classify_public_key("rsa")
    if "ECDSA" in alg:
        return classify_public_key("ec")
    if alg == "ED25519":
        return classify_public_key("ed25519")
    if alg == "ED448":
        return classify_public_key("ed448")
    if alg == "EDDSA":
        return eddsa_unknown()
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
HPKE_HYBRID = {
    "MLKEM768X25519": "X25519MLKEM768",
    "MLKEM768P256": "SecP256r1MLKEM768",
    "MLKEM1024P384": "SecP384r1MLKEM1024",
}
MODP = {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}  # RFC 2409/3526
JS_OKP = {
    "ed25519": lambda: classify_public_key("ed25519"),
    "ed448": lambda: classify_public_key("ed448"),
    "x25519": lambda: classify_group("x25519"),
    "x448": lambda: classify_group("x448"),
}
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
        (re.compile(r"ecdsa\.GenerateKey\(" + B + r"(?:elliptic\.(?P<curve>P\d+)\(\))?"), _ec()),
        (re.compile(r"ecdh\.(?P<curve>P\d+)\(\)"), lambda m: classify_group("secp" + m.group("curve")[1:] + "r1")),
        (re.compile(r"ecdh\.X25519\(\)"), _grp("x25519")),
        (re.compile(r"ed25519\.(?:GenerateKey|NewKeyFromSeed)\("), _pk("ed25519")),
        (
            re.compile(
                r"\brsa\.(?:SignPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\("
            ),
            _pk("rsa"),
        ),
        (re.compile(r"\becdsa\.(?:Sign|Verify|SignASN1|VerifyASN1)\("), _pk("ec")),
        (re.compile(r"\bed25519\.(?:Sign|Verify)\("), _pk("ed25519")),
        (re.compile(r"\bmd5\.(?:New|Sum)\("), _sym("md5")),
        (re.compile(r"\bsha1\.(?:New|Sum)\("), _sym("sha1")),
        (
            re.compile(r"mlkem\.(?:GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(?P<n>768|1024)\("),
            lambda m: classify_group("MLKEM" + m.group("n")),
        ),
        (re.compile(r"\bmldsa\.MLDSA(?P<n>44|65|87)\(\)"), lambda m: classify_public_key(f"ML-DSA-{m.group('n')}")),
        (
            re.compile(r"\bmldsa\.NewParameters\(" + B + r"mldsa\.MLDSA(?P<n>44|65|87)\b"),
            lambda m: classify_public_key(f"ML-DSA-{m.group('n')}"),
        ),
        (re.compile(r"\bmldsa\.NewVerifier\("), _const(mldsa_unknown)),
        (re.compile(r"\bxwing\.(?:Encapsulate|Decapsulate|PublicFromSecret|GenerateKey)\("), _grp("X-Wing")),
        (
            re.compile(r"\becdsa\.NewParameters\(" + B + r"ecdsa\.NistP(?P<n>256|384|521)\b"),
            lambda m: classify_public_key("ec", None, f"P-{m.group('n')}"),
        ),
        (re.compile(r"\becdsa\.(?:NewSigner|NewVerifier|NewPrivateKey|NewPublicKey)\("), _pk("ec")),
        (
            re.compile(r"\bed25519\.(?:NewSigner|NewVerifier|NewPrivateKey|NewPublicKey|NewParameters)\("),
            _pk("ed25519"),
        ),
        (re.compile(r"\belliptic\.GenerateKey\("), _pk("ec")),
        (
            re.compile(
                r"\bmldsa\.(?:GenerateKey|NewPublicKey|NewPrivateKey|Verify|Sign|NewSigner)\w*\((?!" + B + r"mldsa\.MLDSA\d)"
            ),
            _const(mldsa_unknown),
        ),
        (re.compile(r"tls\.X25519MLKEM768\b"), _grp("X25519MLKEM768")),
        (
            re.compile(r"hpke\.(?P<k>MLKEM768X25519|MLKEM768P256|MLKEM1024P384)\(\)"),
            lambda m: classify_group(HPKE_HYBRID[m.group("k")]),
        ),
        (re.compile(r"\bdes\.NewTripleDESCipher\("), _sym("3des")),
        (re.compile(r"\bdes\.NewCipher\("), _sym("des")),
        (re.compile(r"\brc4\.NewCipher\("), _sym("rc4")),
    ],
    "java": [
        (re.compile(r"KeyPairGenerator\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_kpg),
        (re.compile(r"KeyAgreement\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_kpg),
        (re.compile(r"Signature\.getInstance\(" + B + r"\"(?P<alg>[\w-]+)\""), _java_sig),
        (re.compile(r"MessageDigest\.getInstance\(" + B + r"\"(?P<alg>MD5|SHA-?1|SHA)\""), _java_digest),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"DESede[/\"]"), _sym("3des")),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"DES[/\"]"), _sym("des")),
        (re.compile(r"new MLKEMKeyPairGenerator\("), _const(mlkem_unknown)),
        (
            re.compile(r"MLKEMParameters\.ml_kem_(?P<n>512|768|1024)\b"),
            lambda m: classify_group(f"MLKEM{m.group('n')}"),
        ),
        (
            re.compile(r"MLDSAParameters\.ml_dsa_(?P<n>44|65|87)\b"),
            lambda m: classify_public_key(f"ML-DSA-{m.group('n')}"),
        ),
        (re.compile(r"new MLDSASigner\("), _const(mldsa_unknown)),
        (
            re.compile(r"\bKEM\.getInstance\(" + B + r"\"ML-KEM(?:-(?P<n>512|768|1024))?\""),
            lambda m: classify_group(f"MLKEM{m.group('n')}") if m.group("n") else mlkem_unknown(),
        ),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"RC4[/\"]"), _sym("rc4")),
        (re.compile(r"Cipher\.getInstance\(" + B + r"\"Blowfish[/\"]"), _sym("blowfish")),
        (
            re.compile(r"\bKeyFactory\.getInstance\(" + B + r"\"(?P<alg>EC|Ed25519|Ed448|EdDSA|X25519|X448|XDH)\""),
            _java_kpg,
        ),
        (re.compile(r"\bnew Ed25519Signer\("), _pk("ed25519")),
        (re.compile(r"\bnew Ed448Signer\("), _pk("ed448")),
        (re.compile(r"\bMac\.getInstance\(" + B + r"\"Hmac(?P<h>SHA1|MD5)\""), _java_hmac),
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
        (
            re.compile(r"generateKeyPair(?:Sync)?\(" + B + r"['\"](?P<k>ed25519|ed448|x25519|x448)['\"]"),
            lambda m: JS_OKP[m.group("k")](),
        ),
        (re.compile(r"createDiffieHellman\("), _const(dh_unknown)),
        (
            re.compile(r"create(?:Sign|Verify)\(" + B + r"\(?" + B + r"['\"](?P<f>rsa|ecdsa|dsa)[-'\"]", re.I),
            lambda m: {"rsa": classify_public_key("rsa"), "ecdsa": classify_public_key("ec", None, "unknown")}.get(
                m.group("f").lower(), classify_public_key("dsa")
            ),
        ),
        (
            re.compile(r"createDiffieHellmanGroup\(" + B + r"(?:['\"]modp(?P<n>\d+)['\"])?"),
            lambda m: classify_group(f"DH{MODP[m.group('n')]}") if m.group("n") in MODP else dh_unknown(),
        ),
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
# Go rules never need string contents, so they are blanked before matching (an error message that names
# "ed25519.GenerateKey()" is not a call). Java and JS rules read algorithm names from strings, so not there.
_GO_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`')
# Python 3.9+ hashlib flag: the caller declares the hash is not used for security (checksums, cache keys)
NON_SECURITY = re.compile(r"usedforsecurity\s*=\s*False")


# B11: an algorithm named only as a string literal ("SHA1withRSA", 'TripleDES') is evidence too, but weaker:
# the string may feed a wrapper or a lookup table, so these usages are "inferred". Only exact literals count
# (not "RSA keys are fine"), and only on lines with no direct hit.
LITERAL_RE = {
    "java": re.compile(r'"((?:[^"\\\n]|\\.){1,48})"'),
    "js": re.compile(r"""['"]((?:[^'"\\\n]|\\.){1,48})['"]"""),
}
_COMPOSITE = re.compile(r"(sha\d*|md5)with(rsa|ecdsa|dsa)(?:andmgf1|/pss|encryption)?", re.I)
_LIT_ALL = {
    "md5": lambda: classify_symmetric("md5"),
    "md4": lambda: classify_symmetric("md4"),
    "sha1": lambda: classify_symmetric("sha1"),
    "sha-1": lambda: classify_symmetric("sha1"),
    "des": lambda: classify_symmetric("des"),
    "des-cbc": lambda: classify_symmetric("des"),
    "desede": lambda: classify_symmetric("3des"),
    "tripledes": lambda: classify_symmetric("3des"),
    "3des": lambda: classify_symmetric("3des"),
    "des-ede3": lambda: classify_symmetric("3des"),
    "des-ede3-cbc": lambda: classify_symmetric("3des"),
    "rc4": lambda: classify_symmetric("rc4"),
    "arc4": lambda: classify_symmetric("rc4"),
    "arcfour": lambda: classify_symmetric("rc4"),
    "ed25519": lambda: classify_public_key("ed25519"),
    "eddsa": eddsa_unknown,
    "ed448": lambda: classify_public_key("ed448"),
    "x25519": lambda: classify_group("x25519"),
    "x448": lambda: classify_group("x448"),
    **{f"ml-kem-{n}": (lambda n=n: classify_group(f"MLKEM{n}")) for n in (512, 768, 1024)},
    **{f"mlkem{n}": (lambda n=n: classify_group(f"MLKEM{n}")) for n in (512, 768, 1024)},
    "ml-kem": mlkem_unknown,
    "ml-dsa": mldsa_unknown,
    # SSH hybrid key-exchange names (draft-ietf-sshm-mlkem-hybrid-kex)
    "mlkem768x25519-sha256": lambda: classify_group("X25519MLKEM768"),
    "mlkem768nistp256-sha256": lambda: classify_group("SecP256r1MLKEM768"),
    "mlkem1024nistp384-sha384": lambda: classify_group("SecP384r1MLKEM1024"),
    **{f"ml-dsa-{n}": (lambda n=n: classify_public_key(f"ML-DSA-{n}")) for n in (44, 65, 87)},
}
_ASYMMETRIC_NAMES = {"ed25519", "eddsa", "ed448", "x25519", "x448"}
# JOSE identifiers (RS256, ES256, PS256, ...) are deliberately not literals here: earlier labelled rounds treated JWT
# algorithm tables as out of scope, and counting them now would change those rounds' ground truth (see RESULTS.md).
# a literal compared with a key object's type is a check, not an algorithm choice:
# ['rsa', 'rsa-pss'].includes(key.asymmetricKeyType). Only this unambiguous form is skipped; `case 'x':` and object
# keys are often real algorithm dispatch and stay counted.
_TYPE_CHECK = re.compile(r"asymmetricKey(?:Type|Details)")
_LIT_LANG = {
    "java": {
        "rsa": lambda: classify_public_key("rsa"),
        "dsa": lambda: classify_public_key("dsa"),
        "dh": dh_unknown,
        "diffiehellman": dh_unknown,
        "ecdh": ecdh_unknown,
        "xdh": xdh_unknown,
        "rsassa-pss": lambda: classify_public_key("rsa"),
    },
    "js": {
        "rsassa-pkcs1-v1_5": lambda: classify_public_key("rsa"),
        "rsa-pss": lambda: classify_public_key("rsa"),
        "rsa-oaep": lambda: classify_public_key("rsa"),
        "ecdsa": lambda: classify_public_key("ec", None, "unknown"),
        "ecdh": ecdh_unknown,
    },
}


def classify_literal(text: str, language: str) -> Algo | None:
    """The algorithm an exact string literal names, or None."""
    t = text.strip().lower()
    m = _COMPOSITE.fullmatch(t)
    if m:
        if m.group(1) in ("sha1", "sha", "md5"):
            return classify_symmetric("md5" if m.group(1) == "md5" else "sha1")
        if m.group(2) == "rsa":
            return classify_public_key("rsa")
        if m.group(2) == "ecdsa":
            return classify_public_key("ec", None, "unknown")
        return classify_public_key("dsa")
    if language == "python" and t in _ASYMMETRIC_NAMES:
        return None  # in Python these are mostly JWK/COSE identifiers in parsing code, not algorithm choices
    build = _LIT_ALL.get(t) or _LIT_LANG.get(language, {}).get(t)
    return build() if build else None


def literal_usages(literals: list[str], language: str, path: str, line: int) -> list[Usage]:
    """Inferred usages for the algorithm-name literals on one line (one per algorithm)."""
    out, seen = [], set()
    for lit in literals:
        algo = classify_literal(lit, language)
        if algo and algo.name not in seen:
            seen.add(algo.name)
            out.append(Usage(path, line, language, f'"{lit}"', algo, "algorithm named in a string literal", "inferred"))
    return out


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
    for stmt, spans in _statements(text, language):
        target = (
            _GO_STRING.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], stmt)
            if language == "go"
            else stmt
        )
        hits = [(m.start(), m, build) for pattern, build in RULES[language] for m in pattern.finditer(target)]
        hit_lines = set()
        for start, m, build in sorted(hits, key=lambda h: h[0]):
            lineno = next(ln for off, ln, _ in reversed(spans) if off <= start)  # the line where the call starts
            hit_lines |= {ln for off, ln, _ in spans if start <= off < m.end() or ln == lineno}  # every line it spans
            hmac_note = "hmac" if m.group(0).lstrip().startswith("Mac.") else ""  # Mac.getInstance("HmacSHA1")
            api = re.sub(r"\s+", " ", m.group(0)).strip()[:120]
            found.append(Usage(path, lineno, language, api, build(m), hmac_note))
        if language in LITERAL_RE:
            for _, lineno, line in spans:
                if lineno not in hit_lines and not _TYPE_CHECK.search(line):
                    found.extend(literal_usages(LITERAL_RE[language].findall(line), language, path, lineno))
    return found


_ANY_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`[^`]*`')
_COMMENT_TOKEN = re.compile(_ANY_STRING.pattern + r"|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)")
MAX_STATEMENT_LINES = 12


def _mask_block_comments(text: str) -> str:
    """Remove block comments while preserving strings and physical line numbers."""
    return _COMMENT_TOKEN.sub(
        lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0))
        if m.group(0).startswith("/*")
        else m.group(0),
        text,
    )


def _statements(text: str, language: str) -> list[tuple[str, list[tuple[int, int, str]]]]:
    """Logical statements for the pattern languages: physical lines joined while parentheses are open, so a call split
    across lines (``KeyPairGenerator.getInstance( "RSA")``) is matched as one. Each statement keeps its physical
    lines as (offset in the joined text, line number, code without comment) so a match is reported on the line where
    it starts. Comment-only lines are dropped; at most 12 lines are joined.
    """
    marker = COMMENT[language]
    if language in ("go", "java", "js"):
        text = _mask_block_comments(text)
    out: list[tuple[str, list[tuple[int, int, str]]]] = []
    buf: list[tuple[int, int, str]] = []
    joined = ""
    depth = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if depth == 0 and line.lstrip().startswith((marker, "*", "/*")):
            continue
        blank = _ANY_STRING.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], line)
        cut = blank.find("//")
        code = line[:cut] if cut >= 0 else line
        buf.append((len(joined), lineno, code))
        joined += code + " "
        depth += blank[: cut if cut >= 0 else len(blank)].count("(") - blank[: cut if cut >= 0 else len(blank)].count(")")
        if depth <= 0 or len(buf) >= MAX_STATEMENT_LINES:
            out.append((joined, buf))
            buf, joined, depth = [], "", 0
    if buf:
        out.append((joined, buf))
    return out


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
