"""Turn inventory facts into prioritized findings (the migration plan).

Priorities follow the order NIST IR 8547 (final, Oct 2026) and the "harvest now, decrypt later" argument imply:

- P0 fix now: classically broken or failing today (expired/expiring certificates, SHA-1/MD5, keys
  below 112-bit strength, extractable HSM keys), or with a fixed near-term break date: Chrome intends to
  stop trusting ECDSA P-256 CA keys on 2027-03-15 (Chrome Security blog, "Keeping HTTPS Connections Safe
  in Chrome", 2026-12-03), after which certificates chaining to such a CA get a full-page warning.
- P1 key exchange: quantum-vulnerable key establishment on links that carry data worth decrypting
  later. Recorded traffic stays decryptable once a quantum computer exists, so this goes first.
- P2 signatures and long-lived keys: quantum-vulnerable certificates, CA keys and HSM signing keys.
  A forged signature needs the quantum computer at attack time, so this follows key exchange, but
  long-lived roots and HSM keys take years to replace.
- P3 track: quantum-safe or symmetric uses; recorded for completeness.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from .algorithms import BROKEN, HYBRID, SAFE, VULNERABLE, Algo, classify_group
from .certs import Certificate
from .codescan import Usage
from .hsm import TokenKey
from .tlsprobe import Endpoint

ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
EXPIRY_WARN_DAYS = 30
IR8547_DISALLOW = datetime(2036, 1, 1, tzinfo=UTC)  # "disallowed after 2035"
CHROME_P256_CA_DISTRUST = datetime(2027, 3, 15, tzinfo=UTC)
CHROME_P256_SOURCE = "Chrome intends to distrust ECDSA P-256 CA keys (Chrome Security, 2026-12-03)"


def _is_p256(a: Algo) -> bool:
    return a.family == "ECDSA" and a.curve == "P-256"


@dataclass(frozen=True)
class Finding:
    """One prioritized item in the migration plan."""

    priority: str  # P0..P3
    source: str  # tls | code | hsm | file
    location: str
    asset: str
    message: str
    transition: str = ""
    confidence: str = "confirmed"  # observed directly (TLS, certificates, HSM) unless a code scan says otherwise
    exception: str = ""  # set by an unexpired policy exception: kept in the report, ignored by --fail-on


def _cert_findings(cert: Certificate, source: str, where: str, now: datetime) -> list[Finding]:
    out = []
    label = f"cert {cert.subject}"
    days = cert.days_left(now)
    if days < 0:
        out.append(Finding("P0", source, where, label, f"expired {-days} days ago"))
    elif days <= EXPIRY_WARN_DAYS:
        out.append(Finding("P0", source, where, label, f"expires in {days} days ({cert.not_after:%Y-%m-%d}); renew"))
    if cert.signature.status == BROKEN:
        out.append(Finding("P0", source, where, label, f"signed with {cert.signature.name}", cert.signature.transition))
    k = cert.key
    if cert.is_ca and _is_p256(k):
        left = (CHROME_P256_CA_DISTRUST - now).days
        when = f"{CHROME_P256_CA_DISTRUST:%Y-%m-%d}"
        msg = (
            f"P-256 CA key: Chrome stops trusting it on {when} (in {left} days); certificates chaining to this CA"
            " will show a full-page warning. Re-issue under a non-P-256 CA"
            if left > 0
            else f"P-256 CA key: Chrome distrusts ECDSA P-256 CA keys since {when}; re-issue under a non-P-256 CA"
        )
        out.append(Finding("P0", source, where, label, msg, CHROME_P256_SOURCE))
    if k.status == VULNERABLE and k.classical_bits is not None and k.classical_bits < 112:
        out.append(Finding("P0", source, where, label, f"{k.name} key below 112-bit strength", k.transition))
    elif k.status == VULNERABLE:
        role = "CA" if cert.is_ca else "leaf"
        msg = f"{role} key {k.name} is quantum-vulnerable"
        if cert.is_ca and cert.not_after >= IR8547_DISALLOW:
            msg += f"; valid until {cert.not_after:%Y-%m-%d}, past the 2035 disallow date"
        if not cert.is_ca and _is_p256(k):
            msg += "; Chrome recommends moving server keys off ECDSA P-256"
        out.append(Finding("P2", source, where, label, msg, k.transition))
    elif k.status in (SAFE, HYBRID):
        out.append(Finding("P3", source, where, label, f"{k.name} key (quantum-safe)", k.transition))
    return out


def endpoint_findings(ep: Endpoint, now: datetime | None = None) -> list[Finding]:
    """Findings for one probed TLS endpoint."""
    now = now or datetime.now(UTC)
    where = ep.target
    if not ep.reachable:
        err = next((h.error for h in ep.handshakes.values() if h.error), "no handshake completed")
        return [Finding("P0", "tls", where, "endpoint", f"unreachable: {err}")]
    out = []
    pqc = ep.handshakes.get("pqc")
    default = ep.handshakes.get("default")
    protocol = (default.protocol if default and default.ok else "") or next(h.protocol for h in ep.handshakes.values() if h.ok)
    if ep.pqc_supported:
        g = classify_group(pqc.group)
        out.append(Finding("P3", "tls", where, "key exchange", f"supports {g.name} ({g.transition})"))
        if default and default.ok and classify_group(default.group).status not in (HYBRID, SAFE):
            out.append(
                Finding("P1", "tls", where, "key exchange", f"prefers classical {default.group} even when hybrid is offered")
            )
    else:
        detail = f"protocol {protocol}"
        if pqc and pqc.ok:
            detail += f"; a client offering only ML-KEM groups fell back to {pqc.group or 'a non-PQC exchange'}"
        groups = default.group if default and default.ok else "?"
        msg = (
            f"no ML-KEM hybrid key exchange (negotiates {groups}; {detail}); "
            "recorded traffic is exposed to harvest-now-decrypt-later"
        )
        if protocol and protocol != "TLSv1.3":
            msg += "; hybrid ML-KEM groups need TLS 1.3"
        out.append(Finding("P1", "tls", where, "key exchange", msg, classify_group(groups).transition))
    out.extend(_legacy_kx_findings(ep, where))
    for cert in ep.chain:
        out.extend(_cert_findings(cert, "tls", where, now))
    return out


def _legacy_kx_findings(ep: Endpoint, where: str) -> list[Finding]:
    """TLS 1.2 key exchanges a server still accepts: static-RSA key transport and finite-field DHE."""
    out = []
    rsa_kx = ep.handshakes.get("rsa_kx")
    if rsa_kx and rsa_kx.ok:
        out.append(
            Finding(
                "P1",
                "tls",
                where,
                "key exchange",
                f"accepts static-RSA key transport ({rsa_kx.cipher}): no forward secrecy, so anyone who later obtains "
                "the server key, by theft or a quantum computer, decrypts every recorded session; disable TLS_RSA_* suites",
                "removed from TLS 1.3 (RFC 8446); RSA deprecated after 2030, disallowed after 2035 (NIST IR 8547)",
            )
        )
    dhe = ep.handshakes.get("dhe")
    if dhe and dhe.ok:
        m = re.match(r"DH-(\d+)", dhe.group or "")
        bits = int(m.group(1)) if m else 0
        if bits and bits < 2048:
            out.append(
                Finding(
                    "P0",
                    "tls",
                    where,
                    "key exchange",
                    f"accepts finite-field DHE with a {bits}-bit group (below 112-bit strength)",
                )
            )
        else:
            out.append(
                Finding(
                    "P3",
                    "tls",
                    where,
                    "key exchange",
                    f"accepts finite-field DHE ({bits or '?'}-bit, {dhe.cipher}): quantum-vulnerable like ECDH and has "
                    "no ML-KEM hybrid; tracked with the key-exchange finding",
                )
            )
    return out


def file_findings(certs: list[tuple[str, Certificate]], now: datetime | None = None) -> list[Finding]:
    """Findings for certificates found on disk."""
    now = now or datetime.now(UTC)
    by_cert: dict[str, list[str]] = {}
    first: dict[str, Certificate] = {}
    for path, cert in certs:
        key = cert.sha256 or f"{cert.subject}|{cert.serial}"
        by_cert.setdefault(key, []).append(path)
        first.setdefault(key, cert)
    out = []
    issuers = {c.extras["ski"]: c for c in first.values() if c.is_ca and c.extras.get("ski")}
    for key, paths in by_cert.items():
        where = paths[0] if len(paths) == 1 else f"{paths[0]} (+{len(paths) - 1} more: {', '.join(paths[1:])})"
        cert = first[key]
        out.extend(_cert_findings(cert, "file", where, now))
        issuer = issuers.get(cert.extras.get("aki", ""))
        if issuer is not None and issuer is not cert and _is_p256(issuer.key):
            left = (CHROME_P256_CA_DISTRUST - now).days
            when = (
                f"on {CHROME_P256_CA_DISTRUST:%Y-%m-%d} (in {left} days)"
                if left > 0
                else f"since {CHROME_P256_CA_DISTRUST:%Y-%m-%d}"
            )
            out.append(
                Finding(
                    "P0",
                    "file",
                    where,
                    f"cert {cert.subject}",
                    f"chains to {issuer.subject}, a P-256 CA key Chrome stops trusting {when}; re-issue under a non-P-256 CA",
                    CHROME_P256_SOURCE,
                )
            )
    return out


def code_findings(usages: list[Usage]) -> list[Finding]:
    """Findings for source call sites, each carrying the call site's confidence."""
    out = []
    for u in usages:
        before = len(out)
        a: Algo = u.algo
        where = f"{u.path}:{u.line}"
        if a.status == BROKEN and a.primitive == "hash" and u.note == "usedforsecurity=False":
            out.append(
                Finding(
                    "P3",
                    "code",
                    where,
                    a.name,
                    f"{a.name}: declared non-security use ({u.note}); still deprecated for all uses by NIST IR 8547",
                    a.transition,
                )
            )
        elif a.status == BROKEN and a.primitive == "hash" and u.note == "hmac":
            # HMAC security rests on the hash being a PRF, not on collision resistance, so HMAC-SHA1/MD5 is not
            # broken today; it is still deprecated for all uses by IR 8547 and leaves FIPS modules after 2030.
            out.append(
                Finding(
                    "P2",
                    "code",
                    where,
                    a.name,
                    f"{a.name} as an HMAC hash ({u.api}): not broken today (HMAC does not need collision resistance), "
                    "but deprecated by NIST IR 8547; move to HMAC-SHA-256",
                    a.transition,
                )
            )
        elif a.status == BROKEN:
            out.append(Finding("P0", "code", where, a.name, f"{a.name} in use ({u.api})", a.transition))
        elif a.status == VULNERABLE and a.classical_bits is not None and a.classical_bits < 112:
            out.append(Finding("P0", "code", where, a.name, f"{a.name} below 112-bit strength ({u.api})", a.transition))
        elif a.status == VULNERABLE and a.primitive == "key-agree":
            out.append(Finding("P1", "code", where, a.name, f"quantum-vulnerable key agreement ({u.api})", a.transition))
        elif a.status == VULNERABLE:
            out.append(Finding("P2", "code", where, a.name, f"quantum-vulnerable {a.primitive} ({u.api})", a.transition))
        elif a.status in (SAFE, HYBRID):
            out.append(Finding("P3", "code", where, a.name, f"post-quantum {a.primitive} ({u.api})", a.transition))
        for k in range(before, len(out)):
            out[k] = replace(out[k], confidence=u.confidence)
    return out


def dep_findings(deps: list) -> list[Finding]:
    """Tracking findings (P3) for crypto libraries: what each version can do for post-quantum migration."""
    out = []
    for d in deps:
        if d.pq in ("n/a",):
            continue
        label = f"{d.name} {d.version}".strip() + (" (transitive)" if getattr(d, "relation", "direct") == "transitive" else "")
        if d.pq == "no":
            msg = f"{label}: no post-quantum algorithms in this version; {d.note}"
        elif d.pq == "unknown":
            msg = f"{label}: {d.note}"
        elif d.pq == "conditional":
            msg = f"{label}: post-quantum only in some builds; {d.note}"
        else:
            msg = f"{label}: {d.note}"
        out.append(Finding("P3", "deps", d.path, d.name, msg, "", "pattern" if d.pq == "unknown" else "confirmed"))
    return out


def hsm_findings(keys: list[TokenKey], token: str) -> list[Finding]:
    """Findings for keys inside a PKCS#11 token."""
    out = []
    for k in keys:
        where = f"{token}/{k.label}"
        if k.extractable or not k.sensitive:
            out.append(Finding("P0", "hsm", where, k.algo.name, "private key is extractable or not sensitive"))
        if k.algo.status == VULNERABLE:
            out.append(
                Finding(
                    "P2",
                    "hsm",
                    where,
                    k.algo.name,
                    f"HSM key {k.algo.name} is quantum-vulnerable; plan ML-DSA keys (check HSM firmware support)",
                    k.algo.transition,
                )
            )
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Highest priority first, then by source and location."""
    return sorted(findings, key=lambda f: (ORDER[f.priority], f.source, f.location, f.message))
