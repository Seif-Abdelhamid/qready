"""Algorithm catalogue: classical strength, quantum status and NIST transition for each family.

Sources (checked 2026-12-06):
- NIST IR 8547 (final, October 2026, https://doi.org/10.6028/NIST.IR.8547), Tables 2-5: every
  quantum-vulnerable RSA/ECDSA/EdDSA signature and finite-field/EC DH and RSA key-establishment scheme
  at >= 112-bit strength is deprecated after 2030 and disallowed after 2035, whatever its size (the
  2024 draft had spared >= 128-bit keys the 2030 deprecation). ML-DSA-44/65/87 are security categories
  2/3/5 (ML-DSA-44 drops to 1 with an RBG below 192 bits), SLH-DSA 128/192/256 are 1/3/5,
  ML-KEM-512/768/1024 are 1/3/5 and ML-KEM-768 is NIST's recommended default. SHA-1 is deprecated for
  all remaining uses and disallowed in FIPS-validated modules after 2030 (Table 8, note 4).
- FIPS 203 (ML-KEM-512/768/1024 = categories 1/3/5), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
- NIST SP 800-57 Part 1 Rev. 5 Table 2: RSA/DH 2048 = 112 bits, 3072 = 128, 7680 = 192, 15360 = 256;
  ECC key size 224-255 = 112, 256-383 = 128, 384-511 = 192, 512+ = 256.
- SHA-1 for signatures and MD5 are broken classically (SP 800-131A Rev. 2 disallows SHA-1 for
  digital signature generation).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

VULNERABLE = "quantum-vulnerable"
SAFE = "quantum-safe"
HYBRID = "hybrid"
SYMMETRIC = "symmetric"
BROKEN = "classically-broken"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Algo:
    """One classified algorithm instance."""

    name: str  # canonical, e.g. "RSA-2048", "ML-DSA-65", "X25519MLKEM768"
    family: str  # RSA, ECDSA, EdDSA, ECDH, DH, ML-KEM, ML-DSA, SLH-DSA, hybrid-KEM, hash, cipher
    primitive: str  # CycloneDX primitive: signature, kem, key-agree, pke, hash, block-cipher, ae, ...
    status: str
    classical_bits: int | None  # SP 800-57 security strength; None if unknown
    nist_category: int  # CycloneDX nistQuantumSecurityLevel; 0 = meets no category
    transition: str  # what NIST IR 8547 says, or a classical-break note
    parameter_set: str = ""
    curve: str = ""


def rsa_bits(modulus: int) -> int:
    """SP 800-57 security strength for an RSA/DH modulus size."""
    for size, bits in ((15360, 256), (7680, 192), (3072, 128), (2048, 112)):
        if modulus >= size:
            return bits
    return 80 if modulus >= 1024 else 0


def ecc_bits(order_bits: int) -> int:
    """SP 800-57 security strength for an elliptic-curve key size."""
    for size, bits in ((512, 256), (384, 192), (256, 128), (224, 112)):
        if order_bits >= size:
            return bits
    return 80 if order_bits >= 160 else 0


def ir8547_transition(classical_bits: int | None) -> str:
    """Transition NIST IR 8547 (final) gives quantum-vulnerable public-key schemes, at any size >= 112 bits."""
    if classical_bits is not None and classical_bits < 112:
        return "already disallowed (below 112-bit strength)"
    return "deprecated after 2030, disallowed after 2035 (NIST IR 8547)"


_CURVES = {
    "prime256v1": ("P-256", 256),
    "secp256r1": ("P-256", 256),
    "p-256": ("P-256", 256),
    "secp384r1": ("P-384", 384),
    "p-384": ("P-384", 384),
    "secp521r1": ("P-521", 521),
    "p-521": ("P-521", 521),
    "secp224r1": ("P-224", 224),
    "x25519": ("X25519", 256),
    "x448": ("X448", 448),
    "ed25519": ("Ed25519", 256),
    "ed448": ("Ed448", 448),
}

_MLKEM = {"512": 1, "768": 3, "1024": 5}
_MLDSA = {"44": 2, "65": 3, "87": 5}
_SLH = {"128": 1, "192": 3, "256": 5}


def _vuln(name: str, family: str, primitive: str, bits: int | None, curve: str = "") -> Algo:
    return Algo(name, family, primitive, VULNERABLE, bits, 0, ir8547_transition(bits), curve=curve)


# NIST CSOR OIDs (FIPS 203/204/205): an OpenSSL older than 3.5 prints these instead of the names
PQ_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}


def classify_public_key(algorithm: str, size: int | None = None, curve: str = "") -> Algo:
    """Classify a public key as reported by OpenSSL ("rsaEncryption", "id-ecPublicKey", "ML-DSA-65", or an OID)."""
    algorithm = PQ_OIDS.get(algorithm.strip(), algorithm)
    a = algorithm.strip().lower().replace("_", "-")
    if a in ("rsaencryption", "rsa", "rsassa-pss"):
        bits = rsa_bits(size) if size else None
        return _vuln(f"RSA-{size}" if size else "RSA", "RSA", "signature", bits)
    if a in ("id-ecpublickey", "ec", "ecdsa"):
        name, order = _CURVES.get(curve.lower(), (curve, size or 0))
        if not name or name.lower() in ("unknown", "unknown-curve"):
            return _vuln("ECDSA", "ECDSA", "signature", None)
        return _vuln(f"ECDSA-{name}", "ECDSA", "signature", ecc_bits(order) if order else None, curve=name)
    if a in ("ed25519", "ed448"):
        name, order = _CURVES[a]
        return _vuln(name, "EdDSA", "signature", ecc_bits(order), curve=name)
    m = re.fullmatch(r"ml-?dsa-?(44|65|87)", a)
    if m:
        cat = _MLDSA[m.group(1)]
        return Algo(f"ML-DSA-{m.group(1)}", "ML-DSA", "signature", SAFE, None, cat, "FIPS 204", f"ML-DSA-{m.group(1)}")
    m = re.fullmatch(r"slh-?dsa-?(sha2|shake)-?(128|192|256)([sf])?", a)
    if m:
        ps = f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3) or ''}"
        return Algo(ps, "SLH-DSA", "signature", SAFE, None, _SLH[m.group(2)], "FIPS 205", ps)
    m = re.fullmatch(r"ml-?kem-?(512|768|1024)", a)
    if m:
        return classify_group(f"MLKEM{m.group(1)}")
    if a in ("dsa", "dsaencryption"):
        return _vuln("DSA", "DSA", "signature", rsa_bits(size) if size else None)
    return Algo(algorithm, "unknown", "unknown", UNKNOWN, None, 0, "not in catalogue")


def ecdh_unknown() -> Algo:
    """EC Diffie-Hellman whose curve cannot be read from the call site."""
    return _vuln("ECDH", "ECDH", "key-agree", None)


def mldsa_unknown() -> Algo:
    """ML-DSA whose parameter set is not visible at the call site (category 2 at the least, FIPS 204)."""
    return Algo("ML-DSA", "ML-DSA", "signature", SAFE, None, 2, "FIPS 204 (parameter set not visible)")


def mlkem_unknown() -> Algo:
    """ML-KEM whose parameter set is not visible at the call site (category 1 at the least, FIPS 203)."""
    return Algo("ML-KEM", "ML-KEM", "kem", SAFE, None, 1, "FIPS 203 (parameter set not visible)")


def xdh_unknown() -> Algo:
    """X25519 or X448 key agreement where the curve is chosen elsewhere."""
    return _vuln("XDH", "ECDH", "key-agree", None)


def eddsa_unknown() -> Algo:
    """Ed25519 or Ed448 signatures where the curve is chosen elsewhere."""
    return _vuln("EdDSA", "EdDSA", "signature", None)


def dh_unknown() -> Algo:
    """Finite-field Diffie-Hellman whose group size cannot be read from the call site."""
    return _vuln("DH", "DH", "key-agree", None)


def classify_signature(sig_alg: str) -> Algo:
    """Classify a certificate signature algorithm ("sha256WithRSAEncryption", "ML-DSA-65", ...)."""
    s = sig_alg.strip().lower()
    if s.startswith(("sha1with", "md5with")) or s in ("ecdsa-with-sha1", "dsawithsha1"):
        return Algo(sig_alg, "hash", "signature", BROKEN, None, 0, "SHA-1/MD5 signatures disallowed (SP 800-131A)")
    if "rsa" in s:
        return _vuln(sig_alg, "RSA", "signature", None)
    if "ecdsa" in s:
        return _vuln(sig_alg, "ECDSA", "signature", None)
    if s in ("ed25519", "ed448"):
        return classify_public_key(s)
    return classify_public_key(sig_alg)


def classify_group(group: str) -> Algo:
    """Classify a TLS key-exchange group name as OpenSSL prints it."""
    g = group.strip()
    gl = g.lower().replace("-", "").replace("_", "")
    m = re.fullmatch(r"(x25519|secp256r1|secp384r1|x448)mlkem(768|1024)", gl)
    if m:
        cat = _MLKEM[m.group(2)]
        return Algo(
            g,
            "hybrid-KEM",
            "kem",
            HYBRID,
            None,
            cat,
            "hybrid: ML-KEM (FIPS 203) protects the key exchange against a quantum attacker",
            f"ML-KEM-{m.group(2)}",
        )
    if gl in ("xwing", "xwingmlkem768x25519"):
        return Algo(
            "X-Wing",
            "hybrid-KEM",
            "kem",
            HYBRID,
            None,
            3,
            "hybrid: ML-KEM-768 (FIPS 203) + X25519 (X-Wing, IETF CFRG draft)",
            "ML-KEM-768",
        )
    m = re.fullmatch(r"mlkem(512|768|1024)", gl)
    if m:
        return Algo(f"ML-KEM-{m.group(1)}", "ML-KEM", "kem", SAFE, None, _MLKEM[m.group(1)], "FIPS 203")
    if gl in ("x25519", "x448", "secp256r1", "prime256v1", "secp384r1", "secp521r1"):
        name, order = _CURVES.get(gl, (g, 256))
        return _vuln(name, "ECDH", "key-agree", ecc_bits(order), curve=name)
    m = re.fullmatch(r"(?:ffdhe|dh)(\d+)", gl)
    if m:
        return _vuln(f"DH-{m.group(1)}", "DH", "key-agree", rsa_bits(int(m.group(1))))
    return Algo(g, "unknown", "key-agree", UNKNOWN, None, 0, "not in catalogue")


# Symmetric primitives and hashes seen in code: Grover's algorithm only halves their strength, so
# AES-128+ and SHA-256+ need no PQC migration; MD5/SHA-1/DES/RC4 are already broken classically.
_SYMMETRIC = {
    "md5": ("MD5", "hash", BROKEN, "broken (collisions); replace now"),
    "md4": ("MD4", "hash", BROKEN, "broken (collisions and preimage attacks); replace now"),
    "sha1": (
        "SHA-1",
        "hash",
        BROKEN,
        "collisions; disallowed for signatures (SP 800-131A); deprecated for all uses, out of FIPS modules after 2030 (IR 8547)",
    ),
    "des": ("DES", "block-cipher", BROKEN, "broken (56-bit key); replace now"),
    "3des": ("3DES", "block-cipher", BROKEN, "disallowed for encryption after 2023 (SP 800-131A)"),
    "rc4": ("RC4", "stream-cipher", BROKEN, "broken; replace now"),
    "blowfish": (
        "Blowfish",
        "block-cipher",
        BROKEN,
        "64-bit block (birthday attacks after ~32 GB, Sweet32); not NIST approved; replace with AES",
    ),
    "sha256": ("SHA-256", "hash", SYMMETRIC, "no PQC change needed"),
    "sha384": ("SHA-384", "hash", SYMMETRIC, "no PQC change needed"),
    "sha512": ("SHA-512", "hash", SYMMETRIC, "no PQC change needed"),
    "aes": ("AES", "block-cipher", SYMMETRIC, "no PQC change needed (prefer 256-bit keys)"),
    "aes-gcm": ("AES-GCM", "ae", SYMMETRIC, "no PQC change needed (prefer 256-bit keys)"),
}


def classify_symmetric(key: str) -> Algo:
    """Classify a hash or symmetric cipher found in source code."""
    name, prim, status, note = _SYMMETRIC[key]
    return Algo(name, "hash" if prim == "hash" else "cipher", prim, status, None, 0, note)


def needs_migration(a: Algo) -> bool:
    """True when the asset must be replaced (quantum-vulnerable or already broken)."""
    return a.status in (VULNERABLE, BROKEN)
