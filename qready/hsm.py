"""Inventory keys in a PKCS#11 token (HSM) from ``pkcs11-tool --list-objects`` output.

Reading the listing (rather than binding a PKCS#11 library) keeps qready dependency-free and works
with any vendor module OpenSC can load. Only metadata is read: key type, size, label, id and the
access flags. Private key material is never requested.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

from .algorithms import Algo, classify_public_key


@dataclass
class TokenKey:
    """One private key in a token."""

    label: str
    key_id: str
    algo: Algo
    sensitive: bool
    extractable: bool
    local: bool  # generated inside the token


def parse_objects(text: str) -> list[TokenKey]:
    """Private keys from a ``--list-objects`` listing, sized from their matching public keys."""
    blocks = re.split(r"\n(?=\S.* Object;)", "\n" + text)
    pub_bits: dict[str, int] = {}
    privs: list[tuple[str, str, str, str]] = []
    for b in blocks:
        head = b.strip().splitlines()[0] if b.strip() else ""
        label = (re.search(r"label:\s*(.+)", b) or [None, ""])[1].strip()
        key_id = (re.search(r"ID:\s*(\S+)", b) or [None, ""])[1]
        bits = re.search(r"(\d+) bits", head)
        if head.startswith("Public Key Object") and bits:
            pub_bits[label] = int(bits.group(1))
        elif head.startswith("Private Key Object"):
            kind = head.split(";", 1)[1].split()[0] if ";" in head else "unknown"
            access = (re.search(r"Access:\s*(.+)", b) or [None, ""])[1]
            privs.append((label, key_id, kind, access))
    keys = []
    for label, key_id, kind, access in privs:
        size = pub_bits.get(label)
        if kind == "RSA":
            algo = classify_public_key("rsa", size)
        elif kind in ("EC", "ECDSA"):
            algo = classify_public_key("ec", size, {256: "P-256", 384: "P-384", 521: "P-521"}.get(size or 0, ""))
        else:
            algo = classify_public_key(kind, size)
        keys.append(
            TokenKey(
                label=label,
                key_id=key_id,
                algo=algo,
                sensitive="sensitive" in access,
                extractable="never extractable" not in access and "extractable" in access,
                local="local" in access,
            )
        )
    return keys


def list_token(module: str, token_label: str, pin_env: str = "QREADY_PKCS11_PIN") -> list[TokenKey]:
    """Run ``pkcs11-tool --list-objects`` against a token.

    The PIN stays in the environment: ``--pin env:NAME`` makes OpenSC read it there, so it never appears
    on the command line (which other local users can read with ``ps``).
    """
    pin = os.environ.get(pin_env)
    if not pin:
        raise RuntimeError(f"set {pin_env} to the token user PIN")
    tool = shutil.which("pkcs11-tool")
    if not tool:
        raise RuntimeError("pkcs11-tool (OpenSC) not found on PATH")
    out = subprocess.run(
        [tool, "--module", module, "--token-label", token_label, "--login", "--pin", f"env:{pin_env}", "--list-objects"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    return parse_objects(out)
