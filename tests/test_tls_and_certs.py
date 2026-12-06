import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from qready import tlsprobe
from qready.algorithms import BROKEN, SAFE, VULNERABLE
from qready.certs import parse_pem, parse_text, scan_dir, split_pem
from qready.tlsprobe import Handshake, TargetError, parse_s_client, parse_target, probe

F = Path(__file__).parent / "fixtures"


def fx(name: str) -> str:
    return (F / name).read_text()


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("example.internal:443", ("example.internal", 443)),
        ("127.0.0.1:44301", ("127.0.0.1", 44301)),
        ("[::1]:8443", ("::1", 8443)),
    ],
)
def test_parse_target_accepts_host_port(target, expected):
    assert parse_target(target) == expected


@pytest.mark.parametrize(
    "bad", ["example.com", "example.com:0", "example.com:70000", "10.0.0.0/24:443", "a b:443", ":443", "-x:1"]
)
def test_parse_target_rejects_ranges_and_garbage(bad):
    with pytest.raises(TargetError):
        parse_target(bad)


def test_s_client_hybrid_group():
    hs = parse_s_client(fx("sclient_pqc.txt"))
    assert hs.ok and hs.protocol == "TLSv1.3" and hs.group == "X25519MLKEM768"


def test_s_client_classical_group_from_temp_key_line():
    hs = parse_s_client(fx("sclient_x25519.txt"))
    assert hs.ok and hs.group == "X25519"


def test_s_client_tls12_dhe_fallback_and_ecdh():
    dhe = parse_s_client(fx("sclient_tls12_dhe.txt"))
    assert dhe.ok and dhe.protocol == "TLSv1.2" and dhe.group == "DH-2048"
    ecdh = parse_s_client(fx("sclient_tls12_ecdh.txt"))
    assert ecdh.group == "prime256v1"


def test_s_client_failed_handshake():
    hs = parse_s_client(fx("sclient_fail.txt"))
    assert not hs.ok and "alert" in hs.error.lower()


def _endpoint(pqc_group: str, default_group: str = "X25519") -> tlsprobe.Endpoint:
    ep = tlsprobe.Endpoint("h:1", "h", 1)
    ep.handshakes = {
        "pqc": Handshake(True, "TLSv1.2" if pqc_group.startswith("DH") else "TLSv1.3", "C", pqc_group),
        "default": Handshake(True, "TLSv1.3", "C", default_group),
    }
    return ep


def test_pqc_support_requires_a_pqc_group_not_just_a_handshake():
    assert _endpoint("X25519MLKEM768").pqc_supported
    assert not _endpoint("DH-2048").pqc_supported
    assert _endpoint("X25519MLKEM768", "X25519MLKEM768").default_group.name == "X25519MLKEM768"


def test_probe_runs_three_handshakes_and_parses_chain(monkeypatch):
    calls = []
    pqc_out = fx("sclient_pqc.txt") + "\n" + fx("classic.lab.pem")

    def fake_run(cmd, **kw):
        calls.append(cmd)
        groups = cmd[cmd.index("-groups") + 1] if "-groups" in cmd else None
        out = pqc_out if groups == tlsprobe.PQC_GROUPS else fx("sclient_x25519.txt")
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(tlsprobe.subprocess, "run", fake_run)
    monkeypatch.setattr(tlsprobe, "parse_pem", lambda pem, openssl: parse_text(fx("x509_classic.lab.txt")))
    ep = probe("127.0.0.1:44302")
    assert len(calls) == 5 and all("-showcerts" in c for c in calls)
    assert [c[c.index("-cipher") + 1] for c in calls[3:]] == ["kRSA:@SECLEVEL=0", "kDHE:@SECLEVEL=0"]
    assert ep.pqc_supported and ep.reachable and len(ep.chain) == len(split_pem(pqc_out)) == 2


def test_tls12_static_rsa_and_dhe_are_reported():
    from qready.findings import endpoint_findings
    from qready.tlsprobe import Endpoint

    krsa = parse_s_client(fx("sclient_tls12_krsa.txt"))
    kdhe = parse_s_client(fx("sclient_tls12_kdhe.txt"))
    assert krsa.ok and krsa.cipher == "AES256-GCM-SHA384" and kdhe.ok and kdhe.group == "DH-2048"
    ep = Endpoint("lab:44305", "lab", 44305)
    ep.handshakes = {"default": parse_s_client(fx("sclient_tls12_ecdh.txt")), "rsa_kx": krsa, "dhe": kdhe}
    fs = {f.message.split(" (")[0]: f.priority for f in endpoint_findings(ep)}
    assert fs["accepts static-RSA key transport"] == "P1" and fs["accepts finite-field DHE"] == "P3"
    weak = Handshake(True, "TLSv1.2", "DHE-RSA-AES128-SHA", "DH-1024")
    ep.handshakes = {"default": parse_s_client(fx("sclient_tls12_ecdh.txt")), "dhe": weak}
    assert any(f.priority == "P0" and "1024-bit" in f.message for f in endpoint_findings(ep))
    # refused legacy handshakes (a TLS 1.3-only server) add nothing and do not make a dead host "reachable"
    ep.handshakes = {"pqc": Handshake(False), "rsa_kx": krsa}
    assert not ep.reachable


def test_probe_timeout(monkeypatch):
    def boom(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(tlsprobe.subprocess, "run", boom)
    ep = probe("127.0.0.1:1")
    assert not ep.reachable and ep.handshakes["pqc"].error == "timeout" and ep.chain == []


def test_parse_classical_leaf():
    c = parse_text(fx("x509_classic.lab.txt"), "ab")
    assert c.subject.startswith("CN=classic.lab") and c.issuer.startswith("CN=classical-int")
    assert c.key.name == "ECDSA-P-256" and c.key.status == VULNERABLE
    assert c.signature.name == "sha256WithRSAEncryption" and not c.is_ca and not c.self_signed
    assert c.not_after > c.not_before and c.serial


def test_parse_ml_dsa_leaf_and_root():
    c = parse_text(fx("x509_pqc.lab.txt"))
    assert c.key.name == "ML-DSA-65" and c.key.status == SAFE and c.signature.status == SAFE
    root = parse_text(fx("x509_classical-root.txt"))
    assert root.is_ca and root.self_signed and root.key.name == "RSA-3072"


def test_parse_legacy_sha1_rsa1024():
    c = parse_text(fx("x509_legacy-1024.txt"))
    assert c.key.name == "RSA-1024" and c.key.classical_bits == 80 and c.signature.status == BROKEN


def test_days_left():
    c = parse_text(fx("x509_classic.lab.txt"))
    assert c.days_left(c.not_after.replace(tzinfo=UTC)) == 0
    assert c.days_left(datetime(1999, 1, 1, tzinfo=UTC)) > 9000


def test_split_pem():
    assert len(split_pem(fx("classic.lab.pem") + "junk\n" + fx("legacy-1024.pem"))) == 2


needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed")


@needs_openssl
def test_parse_pem_with_openssl_cli():
    c = parse_pem(fx("classic.lab.pem"))
    assert c.key.name == "ECDSA-P-256" and len(c.sha256) == 64


@needs_openssl
def test_scan_dir_skips_symlinks(tmp_path):
    (tmp_path / "a.pem").write_text(fx("classic.lab.pem") + fx("legacy-1024.pem"))
    (tmp_path / "link.pem").symlink_to(tmp_path / "a.pem")
    (tmp_path / "notes.txt").write_text(fx("classic.lab.pem"))
    found = scan_dir(str(tmp_path))
    assert [p for p, _ in found] == ["a.pem", "a.pem#1"]
    assert [p for p, _ in scan_dir(str(tmp_path / "a.pem"))] == ["a.pem", "a.pem#1"]


def test_client_that_cannot_offer_mlkem_is_an_error_not_a_finding(monkeypatch):
    # macOS /usr/bin/openssl is LibreSSL: it cannot offer ML-KEM groups, so the "pqc" handshake failing
    # says nothing about the server. qready must refuse instead of reporting "no ML-KEM" (a false P1).
    def fake_run(cmd, **kw):
        if "-groups" in cmd and "MLKEM" in cmd[cmd.index("-groups") + 1]:
            return subprocess.CompletedProcess(cmd, 0, "Failed to set groups 'X25519MLKEM768'\n", "")
        return subprocess.CompletedProcess(cmd, 0, fx("sclient_x25519.txt"), "")

    monkeypatch.setattr(tlsprobe.subprocess, "run", fake_run)
    with pytest.raises(tlsprobe.ClientError, match="cannot offer ML-KEM"):
        tlsprobe.probe("lab:443", openssl="/usr/bin/openssl")


@pytest.mark.parametrize(
    ("banner", "ok"),
    [
        ("OpenSSL 3.5.10 30 Sep 2026 (Library: OpenSSL 3.5.10)", True),
        ("OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)", True),
        ("OpenSSL 3.0.22 1 Jul 2026", False),
        ("LibreSSL 3.3.6", False),
    ],
)
def test_check_openssl_version(monkeypatch, banner, ok):
    monkeypatch.setattr(tlsprobe.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, banner + "\n", ""))
    if ok:
        tlsprobe.check_openssl("openssl")
    else:
        with pytest.raises(tlsprobe.ClientError, match=r"OpenSSL >= 3\.5"):
            tlsprobe.check_openssl("openssl")


def test_check_openssl_missing_binary():
    with pytest.raises(tlsprobe.ClientError, match="not found"):
        tlsprobe.check_openssl("/nonexistent/openssl")
