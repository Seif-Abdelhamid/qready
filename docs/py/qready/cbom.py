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
        self._cert_ids: dict[str, tuple[str, str]] = {}  # bom-ref -> (subject key id, authority key id)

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
        self._cert_ids[ref] = (c.extras.get("ski", ""), c.extras.get("aki", ""))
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

    def library(self, d) -> None:
        """Add a cryptographic library from a dependency manifest (CycloneDX ``library`` with a purl)."""
        if d.ecosystem == "runtime":
            return
        name, namespace = d.name, ""
        if d.ecosystem == "maven" and ":" in d.name:
            namespace, name = d.name.split(":", 1)
        elif d.ecosystem == "npm" and d.name.startswith("@"):
            namespace, name = d.name.split("/", 1)
        purl = f"pkg:{d.ecosystem}/" + (f"{namespace}/" if namespace else "") + name + (f"@{d.version}" if d.version else "")
        ref = _ref("lib", purl)
        self.components.setdefault(
            ref,
            {
                "type": "library",
                "bom-ref": ref,
                "name": name,
                **({"group": namespace} if namespace else {}),
                **({"version": d.version} if d.version else {}),
                "purl": purl,
                "properties": [
                    {"name": "qready:crypto-role", "value": d.role},
                    {"name": "qready:pq-capable", "value": d.pq},
                    {"name": "qready:manifest", "value": d.path},
                    {"name": "qready:relation", "value": getattr(d, "relation", "direct")},
                ],
            },
        )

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
            **({"dependencies": deps} if (deps := self._dependencies()) else {}),
        }

    def _dependencies(self) -> list[dict]:
        """Certificate -> issuing certificate, linked by authority/subject key identifiers (never guessed)."""
        by_ski = {ski: ref for ref, (ski, _) in self._cert_ids.items() if ski}
        deps = []
        for ref, (_ski, aki) in sorted(self._cert_ids.items()):
            issuer = by_ski.get(aki)
            if issuer and issuer != ref:
                deps.append({"ref": ref, "dependsOn": [issuer]})
        return deps
