"""Browser entry points for the website's live demo (run under Pyodide; no OpenSSL there).

Everything returns plain JSON-able dicts so the page can render them. Certificates are parsed with
the ``cryptography`` package that Pyodide ships; algorithms it cannot load (ML-DSA, SLH-DSA) are
recognised from their NIST OIDs.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from .algorithms import BROKEN, HYBRID, PQ_OIDS, SAFE, VULNERABLE, Algo, classify_public_key, classify_signature
from .cbom import CbomBuilder
from .certs import Certificate, split_pem
from .codescan import scan_text
from .findings import code_findings, file_findings, sort_findings

# NIST CSOR OIDs (FIPS 204 / FIPS 205), as listed by OpenSSL 3.5 `openssl list -signature-algorithms`
# shared with the CLI catalogue (qready.algorithms)

PLAIN = {
    VULNERABLE: "Uses cryptography a large quantum computer (or a new attack) could break. Plan to replace it.",
    BROKEN: "Already weak today, even without a quantum computer. Replace it now.",
    SAFE: "Post-quantum: built to resist quantum attacks.",
    HYBRID: "Hybrid post-quantum: safe if either the classical or the post-quantum part holds.",
    "non-security": "Declared not used for security (usedforsecurity=False), e.g. a checksum or ID. NIST still"
    " deprecates SHA-1 for all uses, so plan to replace it, but it is not urgent.",
}


def _usage_status(u) -> str:
    """Status for a call site: a hash the code declares non-security is tracked, not "broken today"."""
    if u.note == "usedforsecurity=False" and u.algo.primitive == "hash":
        return "non-security"
    return effective_status(u.algo)


LANGS = {"python", "go", "java", "js"}


def _oid_der(dotted: str) -> bytes:
    """DER encoding (tag 06) of an OID, used to find PQ algorithm identifiers in raw certificate bytes."""
    a, b, *rest = (int(x) for x in dotted.split("."))
    body = bytearray([40 * a + b])
    for n in rest:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(reversed(chunk))
    return bytes([0x06, len(body)]) + bytes(body)


def _pq_key_from_tbs(cert) -> str | None:
    """ML-DSA/SLH-DSA name of the subject key, found in the TBS bytes.

    For cryptography versions without ``public_key_algorithm_oid`` (Pyodide 0.27 ships 42.x). In the TBS
    the subjectPublicKeyInfo comes after the signature AlgorithmIdentifier, so the last PQ OID wins.
    """
    tbs = cert.tbs_certificate_bytes
    hits = [(tbs.rfind(_oid_der(oid)), name) for oid, name in PQ_OIDS.items()]
    hits = [h for h in hits if h[0] >= 0]
    return max(hits)[1] if hits else None


def _key_algo(cert) -> Algo:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    oid = getattr(cert, "public_key_algorithm_oid", None)
    if oid is not None and oid.dotted_string in PQ_OIDS:
        return classify_public_key(PQ_OIDS[oid.dotted_string])
    try:
        pk = cert.public_key()
    except Exception:  # an algorithm this cryptography build cannot load (e.g. ML-DSA)
        name = _pq_key_from_tbs(cert)
        return classify_public_key(name or (oid.dotted_string if oid is not None else "unknown"))
    if isinstance(pk, rsa.RSAPublicKey):
        return classify_public_key("rsa", pk.key_size)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return classify_public_key("ec", pk.key_size, pk.curve.name)
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return classify_public_key("ed25519")
    if isinstance(pk, ed448.Ed448PublicKey):
        return classify_public_key("ed448")
    if isinstance(pk, dsa.DSAPublicKey):
        return classify_public_key("dsa", pk.key_size)
    return classify_public_key(type(pk).__name__)


def _sig_algo(cert) -> Algo:
    oid = cert.signature_algorithm_oid.dotted_string
    if oid in PQ_OIDS:
        return classify_signature(PQ_OIDS[oid])
    return classify_signature(cert.signature_algorithm_oid._name or oid)


def _to_certificate(cert) -> Certificate:
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtensionOID

    try:
        is_ca = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except Exception:
        is_ca = False
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    extras = {}
    for oid, key, attr in (
        (ExtensionOID.SUBJECT_KEY_IDENTIFIER, "ski", "digest"),
        (ExtensionOID.AUTHORITY_KEY_IDENTIFIER, "aki", "key_identifier"),
    ):
        try:
            value = getattr(cert.extensions.get_extension_for_oid(oid).value, attr)
        except Exception:
            value = None
        if value:
            extras[key] = value.hex()
    return Certificate(
        subject=subject,
        issuer=issuer,
        serial=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        key=_key_algo(cert),
        signature=_sig_algo(cert),
        self_signed=subject == issuer,
        is_ca=is_ca,
        extras=extras,
    )


def effective_status(a: Algo) -> str:
    """Status a person should act on: a key below 112-bit strength is weak today, not just in a quantum future."""
    if a.status == VULNERABLE and a.classical_bits is not None and a.classical_bits < 112:
        return BROKEN
    return a.status


def _finding_dicts(findings) -> list[dict]:
    return [f.__dict__ for f in sort_findings(findings)]


def analyze_certificates(pem_text: str, now: datetime | None = None) -> dict:
    """Classify every PEM certificate in ``pem_text``; return verdicts, findings and a CBOM."""
    from cryptography import x509

    now = now or datetime.now(UTC)
    blocks = split_pem(pem_text)
    if not blocks:
        return {"error": "No PEM certificate found. Paste text that starts with -----BEGIN CERTIFICATE-----."}
    certs, builder = [], CbomBuilder()
    for i, pem in enumerate(blocks):
        try:
            certs.append((f"certificate {i + 1}", _to_certificate(x509.load_pem_x509_certificate(pem.encode()))))
        except Exception as exc:
            return {"error": f"Certificate {i + 1} could not be parsed: {exc}"}
    rows = []
    for where, c in certs:
        builder.certificate(c, where)
        worst = c.key if c.signature.status != BROKEN else c.signature
        status = effective_status(worst)
        rows.append(
            {
                "subject": c.subject,
                "issuer": c.issuer,
                "key": c.key.name,
                "signature": c.signature.name,
                "status": status,
                "plain": PLAIN.get(status, "Not recognised; review manually."),
                "transition": c.key.transition,
                "not_after": c.not_after.date().isoformat(),
                "days_left": c.days_left(now),
                "ca": c.is_ca,
            }
        )
    return {
        "certificates": rows,
        "findings": _finding_dicts(file_findings(certs, now)),
        "cbom": builder.document(now),
    }


def analyze_code(source: str, language: str) -> dict:
    """Scan pasted source code; return call sites, findings and a CBOM."""
    if language not in LANGS:
        return {"error": f"language must be one of {sorted(LANGS)}"}
    ext = {"python": "py", "go": "go", "java": "java", "js": "js"}[language]
    usages = scan_text(source, language, path=f"pasted.{ext}")
    builder = CbomBuilder()
    for u in usages:
        builder.usage(u)
    return {
        "usages": [
            {
                "line": u.line,
                "api": u.api,
                "algorithm": u.algo.name,
                "status": _usage_status(u),
                "plain": PLAIN.get(_usage_status(u), ""),
                "confidence": u.confidence,
                "note": u.note,
            }
            for u in usages
        ],
        "findings": _finding_dicts(code_findings(usages)),
        "cbom": builder.document(),
    }


def to_json(result: dict) -> str:
    """Serialise a result for JavaScript (datetimes as ISO strings)."""
    return json.dumps(result, default=str)
