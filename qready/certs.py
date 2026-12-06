"""Parse X.509 certificates (classical and ML-DSA) through the OpenSSL CLI.

Python's ``cryptography`` package does not parse ML-DSA keys in every version, while OpenSSL >= 3.5
does, so certificates are parsed from ``openssl x509 -text`` output. Only the fields the inventory
needs are extracted.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .algorithms import Algo, classify_public_key, classify_signature

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
OPENSSL_DATE = "%b %d %H:%M:%S %Y %Z"


@dataclass
class Certificate:
    """The inventory-relevant facts of one certificate."""

    subject: str
    issuer: str
    serial: str
    not_before: datetime
    not_after: datetime
    sha256: str
    key: Algo
    signature: Algo
    self_signed: bool
    is_ca: bool
    extras: dict = field(default_factory=dict)

    def days_left(self, now: datetime | None = None) -> int:
        """Whole days until expiry (negative once expired)."""
        now = now or datetime.now(UTC)
        return (self.not_after - now).days


def split_pem(text: str) -> list[str]:
    """Every PEM certificate block in ``text``, in order."""
    return PEM_RE.findall(text)


def _date(value: str) -> datetime:
    return datetime.strptime(" ".join(value.split()), OPENSSL_DATE).replace(tzinfo=UTC)


def parse_text(text: str, fingerprint: str = "") -> Certificate:
    """Build a Certificate from ``openssl x509 -noout -text -subject -issuer -nameopt RFC2253`` output."""

    def grab(pattern: str, default: str = "") -> str:
        m = re.search(pattern, text, re.M)
        return m.group(1).strip() if m else default

    subject = grab(r"^subject=(.*)$")
    issuer = grab(r"^issuer=(.*)$")
    key_alg = grab(r"Public Key Algorithm:\s*(\S+)")
    size = grab(r"Public-Key:\s*\((\d+) bit\)")
    curve = grab(r"NIST CURVE:\s*(\S+)") or grab(r"ASN1 OID:\s*(\S+)")
    sig_alg = grab(r"^\s*Signature Algorithm:\s*(\S+)")
    key = classify_public_key(key_alg, int(size) if size else None, curve)
    is_ca = bool(re.search(r"CA:TRUE", text))
    extras = {}
    ski = grab(r"X509v3 Subject Key Identifier:[^\n]*\n\s*([0-9A-Fa-f:]+)")
    aki = grab(r"X509v3 Authority Key Identifier:[^\n]*\n\s*(?:keyid:)?([0-9A-Fa-f:]+)")
    if ski:
        extras["ski"] = ski.replace(":", "").lower()
    if aki:
        extras["aki"] = aki.replace(":", "").lower()
    return Certificate(
        subject=subject,
        issuer=issuer,
        serial=grab(r"Serial Number:\s*\n?\s*([0-9a-fA-F:]+)").replace(":", "").lower(),
        not_before=_date(grab(r"Not Before\s*:\s*(.+)$")),
        not_after=_date(grab(r"Not After\s*:\s*(.+)$")),
        sha256=fingerprint,
        key=key,
        signature=classify_signature(sig_alg),
        self_signed=subject == issuer,
        is_ca=is_ca,
        extras=extras,
    )


def parse_pem(pem: str, openssl: str = "openssl") -> Certificate:
    """Parse one PEM certificate with the OpenSSL CLI."""
    out = subprocess.run(
        [openssl, "x509", "-noout", "-text", "-subject", "-issuer", "-nameopt", "RFC2253", "-fingerprint", "-sha256"],
        input=pem,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    ).stdout
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", out)
    return parse_text(out, fp.group(1).replace(":", "").lower() if fp else "")


CERT_SUFFIXES = {".pem", ".crt", ".cer"}


def scan_dir(root: str, openssl: str = "openssl") -> list[tuple[str, Certificate]]:
    """Every PEM certificate under ``root`` (no symlinks), as (relative path, Certificate)."""
    import os
    from pathlib import Path

    base = Path(root)
    found = []
    files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.suffix.lower() in CERT_SUFFIXES)
    for path in files:
        if path.is_symlink() or not path.is_file() or os.path.getsize(path) > 1_000_000:
            continue
        rel = str(path.relative_to(base)) if base.is_dir() else path.name
        for i, pem in enumerate(split_pem(path.read_text(errors="replace"))):
            found.append((rel if i == 0 else f"{rel}#{i}", parse_pem(pem, openssl)))
    return found
