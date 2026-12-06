"""Write the inventory as a CycloneDX 1.6 CBOM (cryptographic bill of materials).

Every distinct algorithm becomes one ``cryptographic-asset`` component (assetType ``algorithm``) with
its NIST quantum security category; certificates, TLS endpoints (``protocol``) and HSM keys
(``related-crypto-material``) reference those algorithm components by ``bom-ref``. Source call sites
are recorded as ``evidence.occurrences`` on the algorithm they use. qready-specific facts (status,
NIST transition) go in ``properties`` under the ``qready:`` namespace, as the spec recommends.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime

from . import __version__
from .algorithms import Algo, classify_group
from .certs import Certificate
from .codescan import Usage
from .hsm import TokenKey
from .tlsprobe import Endpoint


def _ref(prefix: str, name: str) -> str:
    return f"{prefix}:{re.sub(r'[^A-Za-z0-9._-]+', '-', name).strip('-').lower()}"


class CbomBuilder:
    """Accumulates components and emits a CycloneDX 1.6 document."""

    def __init__(self) -> None:
        """Start an empty CBOM."""
        self.components: dict[str, dict] = {}

    def algorithm(self, a: Algo, env: str | None = None) -> str:
        """Add (once) and return the bom-ref of an algorithm component."""
        ref = _ref("algo", a.name)
        if ref not in self.components:
            props: dict = {"primitive": a.primitive, "nistQuantumSecurityLevel": a.nist_category}
            if a.classical_bits is not None:
                props["classicalSecurityLevel"] = a.classical_bits
            if a.parameter_set:
                props["parameterSetIdentifier"] = a.parameter_set
            if a.curve:
                props["curve"] = a.curve
            if env:
                props["executionEnvironment"] = env
            self.components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": a.name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "properties": [
                    {"name": "qready:status", "value": a.status},
                    {"name": "qready:transition", "value": a.transition},
                ],
            }
        return ref

    def certificate(self, c: Certificate, where: str) -> str:
        """Add a certificate and its public key; return the certificate bom-ref."""
        ref = _ref("cert", c.sha256 or c.subject)
        if ref in self.components:
            return ref
        key_ref = _ref("key", f"{c.sha256 or c.subject}-pub")
        self.components[key_ref] = {
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": f"public key of {c.subject}",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": self.algorithm(c.key)},
            },
        }
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": c.subject,
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": c.subject,
                    "issuerName": c.issuer,
                    "notValidBefore": c.not_before.isoformat(),
                    "notValidAfter": c.not_after.isoformat(),
                    "signatureAlgorithmRef": self.algorithm(c.signature),
                    "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509",
                },
            },
            "properties": [
                {"name": "qready:location", "value": where},
                {"name": "qready:sha256", "value": c.sha256},
                {"name": "qready:ca", "value": str(c.is_ca).lower()},
            ],
        }
        return ref

    def endpoint(self, ep: Endpoint) -> None:
        """Add one TLS endpoint as a protocol component."""
        hs = ep.handshakes.get("default") or next(iter(ep.handshakes.values()))
        refs = [self.certificate(c, ep.target) for c in ep.chain]
        suites = []
        if hs.ok:
            group_ref = self.algorithm(classify_group(hs.group)) if hs.group else None
            if group_ref:
                refs.insert(0, group_ref)
            suites.append({"name": hs.cipher, "algorithms": [group_ref] if group_ref else []})
        version = hs.protocol.replace("TLSv", "") if hs.ok else ""
        props = {"type": "tls", "cipherSuites": suites, "cryptoRefArray": refs}
        if version:
            props["version"] = version
        self.components[_ref("tls", ep.target)] = {
            "type": "cryptographic-asset",
            "bom-ref": _ref("tls", ep.target),
            "name": f"TLS {ep.target}",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": props},
            "properties": [{"name": "qready:pqc-key-exchange", "value": str(ep.pqc_supported).lower()}],
        }

    def usage(self, u: Usage) -> None:
        """Record a source call site as evidence on its algorithm."""
        comp = self.components[self.algorithm(u.algo)]
        occ = comp.setdefault("evidence", {}).setdefault("occurrences", [])
        ctx = f"{u.language}: {u.api} [confidence: {u.confidence}]" + (f" ({u.note})" if u.note else "")
        occ.append({"location": u.path, "line": u.line, "additionalContext": ctx})

    def token_key(self, k: TokenKey, token: str) -> None:
        """Add a private key held in an HSM token."""
        algo_ref = self.algorithm(k.algo)
        ref = _ref("hsm", f"{token}-{k.label}-{k.key_id}")
        self.components[ref] = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"{token}/{k.label}",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "private-key",
                    "id": k.key_id,
                    "state": "active",
                    "algorithmRef": algo_ref,
                    "securedBy": {"mechanism": "HSM", "algorithmRef": algo_ref},
                },
            },
            "properties": [
                {"name": "qready:sensitive", "value": str(k.sensitive).lower()},
                {"name": "qready:extractable", "value": str(k.extractable).lower()},
            ],
        }

    def document(self, now: datetime | None = None) -> dict:
        """The CycloneDX 1.6 JSON document."""
        now = now or datetime.now(UTC)
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": now.replace(microsecond=0).isoformat(),
                "tools": {"components": [{"type": "application", "name": "qready", "version": __version__}]},
            },
            "components": sorted(self.components.values(), key=lambda c: c["bom-ref"]),
        }
