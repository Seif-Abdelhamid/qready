"""Probe a TLS endpoint you own: post-quantum key exchange support, protocol, cipher and certificate chain.

Each target is probed with ``openssl s_client`` three times:

1. ``pqc``: only hybrid ML-KEM groups offered. A completed handshake proves the server supports a
   post-quantum key exchange.
2. ``classical``: only classical ECDH groups offered. Shows what older clients still negotiate.
3. ``default``: OpenSSL's default group list (hybrid first in OpenSSL >= 3.5), i.e. what a modern
   client actually gets.

When the endpoint answered, two TLS 1.2 checks follow (both are refused by a TLS 1.3-only server):

4. ``rsa_kx``: only static-RSA key-transport suites (``kRSA``). Accepting one means no forward secrecy.
5. ``dhe``: only finite-field DHE suites (``kDHE``), to see the DH group size.

Both allow ``@SECLEVEL=0`` so that weak parameters are observed rather than refused by the local client.

Targets are explicit ``host:port`` pairs; there is no range or list expansion. Only scan systems you
own or are authorized to test.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

from .algorithms import HYBRID, SAFE, Algo, classify_group
from .certs import Certificate, parse_pem, split_pem

PQC_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL_GROUPS = "X25519:P-256:P-384"
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$|^\[[0-9A-Fa-f:]+\]$")


class TargetError(ValueError):
    """Raised for a malformed target."""


class ClientError(RuntimeError):
    """The local OpenSSL cannot run the probe, so no conclusion about the server is possible."""


MIN_OPENSSL = (3, 5)
CLIENT_GROUP_ERRORS = ("Failed to set groups", "Error with command", "unknown group", "Call to SSL_CONF_cmd")


def check_openssl(openssl: str = "openssl") -> None:
    """Raise ClientError unless ``openssl`` is OpenSSL >= 3.5 (the first release that offers ML-KEM groups).

    Without this, a client that cannot offer ML-KEM would make every server look classical-only.
    """
    try:
        out = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=10, check=False).stdout
    except (FileNotFoundError, PermissionError) as exc:
        raise ClientError(f"OpenSSL binary {openssl!r} not found or not executable ({exc.__class__.__name__})") from exc
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out.strip())
    if not m or (int(m.group(1)), int(m.group(2))) < MIN_OPENSSL:
        found = out.strip().splitlines()[0] if out.strip() else "unknown version"
        raise ClientError(
            f"{openssl} is {found}; TLS probing needs OpenSSL >= 3.5 to offer ML-KEM groups "
            "(pass --openssl /path/to/openssl, e.g. Homebrew openssl@3 or Debian 13)"
        )


@dataclass
class Handshake:
    """Result of one s_client run."""

    ok: bool
    protocol: str = ""
    cipher: str = ""
    group: str = ""
    error: str = ""


@dataclass
class Endpoint:
    """Everything learned about one endpoint."""

    target: str
    host: str
    port: int
    handshakes: dict[str, Handshake] = field(default_factory=dict)
    chain: list[Certificate] = field(default_factory=list)

    @property
    def pqc_supported(self) -> bool:
        """True when a handshake offering only ML-KEM groups completed *with* an ML-KEM group.

        A server can still complete that handshake by falling back to finite-field DHE (TLS 1.2), which
        is not post-quantum, so the negotiated group is checked, not just success.
        """
        hs = self.handshakes.get("pqc")
        return bool(hs and hs.ok and classify_group(hs.group).status in (HYBRID, SAFE))

    @property
    def default_group(self) -> Algo | None:
        """The key-exchange group a default (modern) client negotiated."""
        hs = self.handshakes.get("default")
        return classify_group(hs.group) if hs and hs.ok and hs.group else None

    @property
    def reachable(self) -> bool:
        """True when one of the three main handshakes completed (the TLS 1.2 legacy checks do not count)."""
        return any(h.ok for k, h in self.handshakes.items() if k in ("pqc", "classical", "default"))


def parse_target(target: str) -> tuple[str, int]:
    """Split and validate ``host:port``."""
    host, sep, port = target.strip().rpartition(":")
    if not sep or not port.isdigit() or not 0 < int(port) < 65536 or not HOST_RE.match(host):
        raise TargetError(f"bad target {target!r}: expected host:port")
    return host.strip("[]"), int(port)


def _group(out: str) -> str:
    """Key-exchange group from s_client output.

    TLS 1.3 with a named group prints ``Negotiated TLS1.3 group: X25519MLKEM768``; classical groups
    and TLS 1.2 print ``Peer Temp Key: X25519, 253 bits``, ``Peer Temp Key: ECDH, prime256v1, 256 bits``
    or ``Peer Temp Key: DH, 2048 bits`` (``Server Temp Key`` in older OpenSSL).
    """
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if m:
        return m.group(1)
    m = re.search(r"(?:Peer|Server) Temp Key:\s*([^\n]+)", out)
    if not m:
        return ""
    parts = [p.strip() for p in m.group(1).split(",")]
    if parts[0] == "ECDH" and len(parts) > 1:
        return parts[1]
    if parts[0] == "DH" and len(parts) > 1:
        return "DH-" + parts[1].split()[0]
    return parts[0]


def parse_s_client(out: str) -> Handshake:
    """Extract protocol, cipher and key-exchange group from ``openssl s_client`` output."""
    proto = re.search(r"^\s*Protocol\s*:\s*(\S+)", out, re.M) or re.search(r"^New, (TLSv[\d.]+)", out, re.M)
    cipher = re.search(r"Cipher is (\S+)", out) or re.search(r"^\s*Cipher\s*:\s*(\S+)", out, re.M)
    group = _group(out)
    if not cipher or cipher.group(1) in ("(NONE)", "0000"):
        err = re.search(r"^.*(alert|error|errno).*$", out, re.M | re.I)
        return Handshake(False, error=err.group(0).strip()[:200] if err else "handshake failed")
    return Handshake(
        True,
        protocol=proto.group(1) if proto else "",
        cipher=cipher.group(1),
        group=group,
    )


LEGACY = (("rsa_kx", "kRSA:@SECLEVEL=0"), ("dhe", "kDHE:@SECLEVEL=0"))


def _s_client(
    openssl: str, host: str, port: int, groups: str | None, timeout: int, cipher: str | None = None
) -> tuple[Handshake, str]:
    cmd = [openssl, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"]
    if groups:
        cmd += ["-groups", groups]
    if cipher:
        cmd += ["-tls1_2", "-cipher", cipher]
    try:
        res = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return Handshake(False, error="timeout"), ""
    out = res.stdout + res.stderr
    return parse_s_client(out), out


def probe(target: str, openssl: str = "openssl", timeout: int = 10) -> Endpoint:
    """Run the three handshakes against one target and parse its certificate chain."""
    host, port = parse_target(target)
    ep = Endpoint(target, host, port)
    chain_text = ""
    for name, groups in (("pqc", PQC_GROUPS), ("classical", CLASSICAL_GROUPS), ("default", None)):
        hs, out = _s_client(openssl, host, port, groups, timeout)
        if name == "pqc" and not hs.ok and any(e in out for e in CLIENT_GROUP_ERRORS):
            raise ClientError(f"{openssl} cannot offer ML-KEM groups, so {target} cannot be judged; use OpenSSL >= 3.5")
        ep.handshakes[name] = hs
        if hs.ok and not chain_text:
            chain_text = out
    if ep.reachable:
        for name, cipher in LEGACY:
            ep.handshakes[name], _ = _s_client(openssl, host, port, None, timeout, cipher)
    ep.chain = [parse_pem(p, openssl) for p in split_pem(chain_text)]
    return ep
