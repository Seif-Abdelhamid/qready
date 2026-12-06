import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from qready import cli
from qready.algorithms import classify_group
from qready.cbom import CbomBuilder
from qready.certs import parse_text
from qready.codescan import scan
from qready.findings import code_findings, endpoint_findings, file_findings, hsm_findings, sort_findings
from qready.hsm import parse_objects
from qready.report import render
from qready.tlsprobe import Endpoint, Handshake

F = Path(__file__).parent / "fixtures"


def cert(name: str):
    return parse_text((F / f"x509_{name}.txt").read_text(), name.replace(".", "") * 2)


def validator() -> Draft7Validator:
    reg = Registry()
    for n in ("spdx.schema.json", "jsf-0.82.schema.json"):
        reg = reg.with_resource(n, Resource.from_contents(json.loads((F / n).read_text())))
    return Draft7Validator(json.loads((F / "bom-1.6.schema.json").read_text()), registry=reg)


def endpoint(pqc: str | None, default: str, protocol: str = "TLSv1.3", chain=()) -> Endpoint:
    ep = Endpoint("lab:443", "lab", 443)
    ep.handshakes = {
        "pqc": Handshake(pqc is not None, protocol, "TLS_AES_256_GCM_SHA384", pqc or "", "" if pqc else "alert 40"),
        "classical": Handshake(True, protocol, "TLS_AES_256_GCM_SHA384", default),
        "default": Handshake(True, protocol, "TLS_AES_256_GCM_SHA384", default),
    }
    ep.chain = list(chain)
    return ep


def priorities(findings):
    return [(f.priority, f.message.split(";")[0]) for f in findings]


def test_classical_endpoint_is_p1_harvest_now_decrypt_later():
    fs = endpoint_findings(endpoint(None, "X25519", chain=[cert("classic.lab")]))
    assert fs[0].priority == "P1" and "harvest-now-decrypt-later" in fs[0].message
    assert ("P2", "leaf key ECDSA-P-256 is quantum-vulnerable") in priorities(fs)


def test_hybrid_endpoint_with_ml_dsa_chain_is_clean():
    fs = endpoint_findings(endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[cert("pqc.lab")]))
    assert {f.priority for f in fs} == {"P3"}


def test_hybrid_supported_but_classical_preferred():
    fs = endpoint_findings(endpoint("X25519MLKEM768", "X25519"))
    assert ("P1", "prefers classical X25519 even when hybrid is offered") in priorities(fs)


def test_tls12_dhe_fallback_is_called_out():
    fs = endpoint_findings(endpoint("DH-2048", "prime256v1", protocol="TLSv1.2"))
    msg = fs[0].message
    assert fs[0].priority == "P1" and "fell back to DH-2048" in msg and "need TLS 1.3" in msg


def test_unreachable_endpoint():
    ep = Endpoint("lab:1", "lab", 1)
    ep.handshakes = {"pqc": Handshake(False, error="timeout")}
    (f,) = endpoint_findings(ep)
    assert f.priority == "P0" and "timeout" in f.message


def test_certificate_lifecycle_findings():
    c = cert("classic.lab")
    soon = endpoint_findings(endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[c]), now=c.not_after - timedelta(days=3))
    assert any(f.priority == "P0" and f.message.startswith("expires in 3 days") for f in soon)
    late = endpoint_findings(endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[c]), now=c.not_after + timedelta(days=10))
    assert any(f.priority == "P0" and f.message.startswith("expired 10 days ago") for f in late)


def test_legacy_and_long_lived_root_findings():
    legacy = file_findings([("legacy.pem", cert("legacy-1024"))])
    assert {f.priority for f in legacy} == {"P0"} and len(legacy) == 2
    root = cert("classical-root")
    fs = file_findings([("root.pem", root)], now=datetime(2026, 12, 6, tzinfo=UTC))
    if root.not_after.year >= 2036:
        assert "past the 2035 disallow date" in fs[0].message


def test_duplicate_certificate_files_reported_once():
    c = cert("classic.lab")
    fs = file_findings([("a.pem", c), ("chain.pem", c), ("bundle.pem", c)])
    assert len(fs) == 1 and fs[0].location == "a.pem (+2 more: chain.pem, bundle.pem)"


def test_code_findings_priorities():
    fs = sort_findings(code_findings(scan(F / "code")))
    by_prio = {p: [f for f in fs if f.priority == p] for p in ("P0", "P1", "P2", "P3")}
    assert {f.asset for f in by_prio["P0"]} == {"MD5", "SHA-1", "RSA-1024"}
    assert all(f.message.startswith("quantum-vulnerable key agreement") for f in by_prio["P1"])
    assert {f.asset for f in by_prio["P3"]} == {"ML-KEM-768", "X25519MLKEM768", "ML-DSA-65"}
    assert [f.priority for f in fs] == sorted(f.priority for f in fs)


def test_hsm_findings():
    keys = parse_objects((F / "pkcs11_objects.txt").read_text())
    fs = hsm_findings(keys, "lab")
    assert len(fs) == 3 and {f.priority for f in fs} == {"P2"}
    assert "ML-DSA" in fs[0].message


def test_cbom_validates_against_cyclonedx_1_6():
    b = CbomBuilder()
    b.endpoint(endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[cert("pqc.lab")]))
    b.endpoint(endpoint(None, "X25519", chain=[cert("classic.lab")]))
    for u in scan(F / "code"):
        b.usage(u)
    b.certificate(cert("legacy-1024"), "legacy.pem")
    for k in parse_objects((F / "pkcs11_objects.txt").read_text()):
        b.token_key(k, "lab")
    doc = b.document()
    errors = list(validator().iter_errors(doc))
    assert errors == [], [e.message for e in errors[:3]]
    algos = {c["name"]: c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"}
    assert algos["ML-DSA-65"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert algos["X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "ML-KEM-768"
    assert algos["RSA-2048"]["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] == 112
    assert {o["location"] for o in algos["SHA-1"]["evidence"]["occurrences"]} == {
        "Signer.java",
        "tls.go",
        "webcrypto.ts",
    }
    refs = {c["bom-ref"] for c in doc["components"]}
    for c in doc["components"]:
        props = c["cryptoProperties"]
        for key in ("certificateProperties", "relatedCryptoMaterialProperties"):
            for field in ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"):
                if field in props.get(key, {}):
                    assert props[key][field] in refs
        for r in props.get("protocolProperties", {}).get("cryptoRefArray", []):
            assert r in refs


def test_cbom_algorithm_added_once():
    b = CbomBuilder()
    assert b.algorithm(classify_group("X25519")) == b.algorithm(classify_group("x25519"))
    assert len(b.components) == 1


def test_report_markdown():
    fs = sort_findings(code_findings(scan(F / "code")))
    md = render(fs, {"source call sites": 19, "TLS endpoints": 0}, now=datetime(2026, 12, 6, tzinfo=UTC))
    assert md.startswith("# qready crypto inventory") and "19 source call sites" in md and "TLS endpoints" not in md
    assert md.index("## P0") < md.index("## P1") < md.index("## P2") < md.index("## P3")


def test_cli_code_scan_writes_cbom_and_report(tmp_path, capsys):
    cbom, report = tmp_path / "c.json", tmp_path / "r.md"
    rc = cli.main(["scan", "--code", str(F / "code"), "--cbom", str(cbom), "--report", str(report), "--fail-on", "P0"])
    assert rc == 1
    assert list(validator().iter_errors(json.loads(cbom.read_text()))) == []
    assert "## P0" in report.read_text()
    assert cli.main(["scan", "--code", str(F / "code" / "payments.py")]) == 0
    assert "qready crypto inventory" in capsys.readouterr().out


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed")
def test_cli_certs(tmp_path):
    (tmp_path / "c.pem").write_text((F / "classic.lab.pem").read_text())
    assert cli.main(["scan", "--certs", str(tmp_path), "--report", str(tmp_path / "r.md"), "--fail-on", "P1"]) == 0
    assert cli.main(["scan", "--certs", str(tmp_path), "--report", str(tmp_path / "r.md"), "--fail-on", "P2"]) == 1


def test_cli_rejects_bad_targets_and_options(tmp_path, capsys):
    assert cli.main(["scan", "--tls", "10.0.0.0/24"]) == 2
    many = tmp_path / "t.txt"
    many.write_text("\n".join(f"h{i}.lab:443  # comment" for i in range(300)))
    assert cli.main(["scan", "--targets", str(many)]) == 2
    assert cli.main(["scan", "--pkcs11-module", "x.so"]) == 2
    assert "at most 256" in capsys.readouterr().err


def test_cli_probe_and_token_paths(monkeypatch, tmp_path):
    ep = endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[cert("pqc.lab")])
    monkeypatch.setattr(cli, "probe", lambda t, openssl: ep)
    monkeypatch.setattr(cli, "check_openssl", lambda openssl: None)  # CI runners ship OpenSSL 3.0
    keys = parse_objects((F / "pkcs11_objects.txt").read_text())
    monkeypatch.setattr(cli, "list_token", lambda module, token: keys)
    targets = tmp_path / "t.txt"
    targets.write_text("# lab\nlab:443\n")
    out = tmp_path / "r.md"
    rc = cli.main(
        [
            "scan",
            "--targets",
            str(targets),
            "--pkcs11-module",
            "x.so",
            "--token",
            "lab",
            "--report",
            str(out),
            "--fail-on",
            "P2",
        ]
    )
    assert rc == 1 and "3 HSM keys" in out.read_text() and "1 TLS endpoints" in out.read_text()


def test_p256_ca_key_hits_chrome_distrust_date():
    # Chrome intends to stop trusting ECDSA P-256 CA keys on 2027-03-15 (Chrome Security, 2026-12-03)
    ca = cert("p256ca")
    before = file_findings([("ca.pem", ca)], now=datetime(2026, 12, 6, tzinfo=UTC))
    p0 = [f for f in before if f.priority == "P0" and "Chrome" in f.message]
    assert len(p0) == 1 and "99 days" in p0[0].message and "2027-03-15" in p0[0].message
    after = file_findings([("ca.pem", ca)], now=datetime(2027, 4, 1, tzinfo=UTC))
    assert any(f.priority == "P0" and "distrusts" in f.message for f in after)


def test_p256_leaf_key_is_not_a_chrome_p0_but_is_noted():
    fs = file_findings([("leaf.pem", cert("classic.lab"))], now=datetime(2026, 12, 6, tzinfo=UTC))
    assert not [f for f in fs if f.priority == "P0" and "Chrome" in f.message]
    p2 = [f for f in fs if f.priority == "P2"]
    assert p2 and "Chrome recommends moving server keys off ECDSA P-256" in p2[0].message


def test_p256_ca_in_tls_chain_is_flagged():
    fs = endpoint_findings(endpoint("X25519MLKEM768", "X25519MLKEM768", chain=[cert("pqc.lab"), cert("p256ca")]))
    assert any(f.priority == "P0" and "P-256 CA key" in f.message for f in fs)


def test_cli_refuses_tls_scan_with_unusable_openssl(monkeypatch, capsys):
    from qready.tlsprobe import ClientError

    def bad(openssl):
        raise ClientError("openssl is LibreSSL 3.3.6; TLS probing needs OpenSSL >= 3.5")

    monkeypatch.setattr(cli, "check_openssl", bad)
    monkeypatch.setattr(cli, "probe", lambda t, openssl: pytest.fail("must not probe"))
    assert cli.main(["scan", "--tls", "lab:443"]) == 2
    assert "OpenSSL >= 3.5" in capsys.readouterr().err


def test_confidence_flows_from_code_to_findings_report_and_cbom():
    from qready.codescan import scan_text

    us = scan_text(
        "from cryptography.hazmat.primitives.asymmetric import padding\npadding.PSS(mgf=None, salt_length=0)\n"
        "rsa.generate_private_key(key_size=2048)\n",
        "python",
    )
    fs = code_findings(us)
    assert [f.confidence for f in fs] == ["inferred", "pattern"]
    assert "| inferred |" in render(fs, {"source call sites": 2})
    b = CbomBuilder()
    for u in us:
        b.usage(u)
    ctx = [o["additionalContext"] for c in b.document()["components"] for o in c.get("evidence", {}).get("occurrences", [])]
    assert any("[confidence: inferred]" in c for c in ctx)
    assert {f.confidence for f in endpoint_findings(endpoint(None, "X25519"))} == {"confirmed"}


# ---- B4: chain awareness (SKI/AKI) ----


def test_key_identifiers_are_parsed():
    leaf, ca = cert("p256-leaf"), cert("p256-issuer")
    assert leaf.extras["aki"] == ca.extras["ski"] == "bab38ad097d3edd76c68dfd0853e4f2a38be5959"


def test_leaf_chaining_to_p256_ca_in_another_file_is_p0():
    now = datetime(2026, 12, 6, tzinfo=UTC)
    fs = file_findings([("leaf.pem", cert("p256-leaf")), ("ca.pem", cert("p256-issuer"))], now=now)
    chained = [f for f in fs if f.location == "leaf.pem" and "chains to" in f.message]
    assert len(chained) == 1 and chained[0].priority == "P0" and "CN=p256-issuing-ca" in chained[0].message
    alone = file_findings([("leaf.pem", cert("p256-leaf"))], now=now)
    assert not [f for f in alone if "chains to" in f.message]  # issuer unknown: no guess


def test_cbom_records_issuer_dependencies():
    b = CbomBuilder()
    b.certificate(cert("p256-leaf"), "leaf.pem")
    b.certificate(cert("p256-issuer"), "ca.pem")
    doc = b.document()
    deps = {d["ref"]: d.get("dependsOn", []) for d in doc["dependencies"]}
    leaf_ref = next(c["bom-ref"] for c in doc["components"] if c["name"] == "CN=shop.lab,O=qready lab")
    ca_ref = next(c["bom-ref"] for c in doc["components"] if c["name"] == "CN=p256-issuing-ca,O=qready lab")
    assert deps[leaf_ref] == [ca_ref]
    errors = list(validator().iter_errors(doc))
    assert not errors, errors[0].message
