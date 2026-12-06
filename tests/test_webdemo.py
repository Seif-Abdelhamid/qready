import json
from datetime import UTC, datetime
from pathlib import Path

from qready.webdemo import PQ_OIDS, analyze_certificates, analyze_code, to_json
from tests.test_findings_cbom_cli import validator

F = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 6, tzinfo=UTC)


def test_classical_chain():
    r = analyze_certificates((F / "classic.chain.pem").read_text(), NOW)
    assert [(c["key"], c["status"], c["ca"]) for c in r["certificates"]] == [
        ("ECDSA-P-256", "quantum-vulnerable", False),
        ("RSA-2048", "quantum-vulnerable", True),
    ]
    assert "Plan to replace" in r["certificates"][0]["plain"]
    assert list(validator().iter_errors(json.loads(to_json(r["cbom"])))) == []


def test_ml_dsa_certificate_recognised_by_oid():
    (c,) = analyze_certificates((F / "pqc.lab.pem").read_text(), NOW)["certificates"]
    assert (c["key"], c["signature"], c["status"]) == ("ML-DSA-65", "ML-DSA-65", "quantum-safe")
    assert PQ_OIDS["2.16.840.1.101.3.4.3.18"] == "ML-DSA-65"


def test_legacy_certificate_is_broken_now():
    (c,) = analyze_certificates((F / "legacy-1024.pem").read_text(), NOW)["certificates"]
    assert c["status"] == "classically-broken" and "Replace it now" in c["plain"]


def test_bad_input():
    assert "No PEM certificate" in analyze_certificates("hello")["error"]
    broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    assert "could not be parsed" in analyze_certificates(broken)["error"]
    assert "language must be" in analyze_code("x", "cobol")["error"]


def test_code_analysis():
    r = analyze_code((F / "code" / "tls.go").read_text(), "go")
    assert [(u["line"], u["algorithm"]) for u in r["usages"]][:2] == [(14, "RSA-1024"), (15, "ECDSA-P-256")]
    assert any(f["priority"] == "P0" for f in r["findings"])
    assert list(validator().iter_errors(json.loads(to_json(r["cbom"])))) == []


def test_old_cryptography_without_public_key_algorithm_oid():
    """Pyodide 0.27 ships cryptography 42.x, which lacks Certificate.public_key_algorithm_oid."""
    from cryptography import x509

    from qready.webdemo import _key_algo, _oid_der

    assert _oid_der("2.16.840.1.101.3.4.3.18") == bytes.fromhex("0609608648016503040312")

    class Old:
        def __init__(self, cert):
            self._c = cert
            self.tbs_certificate_bytes = cert.tbs_certificate_bytes

        def public_key(self):
            if "ML-DSA" in self._c.subject.rfc4514_string() or "pqc" in self._c.subject.rfc4514_string():
                raise ValueError("unsupported key type")
            return self._c.public_key()

    pqc = x509.load_pem_x509_certificate((F / "pqc.lab.pem").read_bytes())
    classic = x509.load_pem_x509_certificate((F / "classic.lab.pem").read_bytes())
    assert _key_algo(Old(pqc)).name == "ML-DSA-65"
    assert _key_algo(Old(classic)).name == "ECDSA-P-256"


def test_weak_classical_key_is_broken_today():
    r = analyze_code((F / "code" / "tls.go").read_text(), "go")
    assert r["usages"][0]["algorithm"] == "RSA-1024" and r["usages"][0]["status"] == "classically-broken"


def test_demo_flags_p256_ca_for_chrome_deadline():
    from datetime import UTC, datetime

    pem = (Path(__file__).parent / "fixtures" / "p256-ca.pem").read_text()
    r = analyze_certificates(pem, now=datetime(2026, 12, 6, tzinfo=UTC))
    assert any(f["priority"] == "P0" and "Chrome" in f["message"] for f in r["findings"])


def test_declared_non_security_hash_is_not_called_broken():
    r = analyze_code("from hashlib import sha1\nsha1(b'x', usedforsecurity=False)\nsha1(b'y')\n", "python")
    assert [u["status"] for u in r["usages"]] == ["non-security", "classically-broken"]
    assert "not urgent" in r["usages"][0]["plain"] and r["usages"][0]["confidence"] == "confirmed"


def test_demo_links_leaf_to_p256_issuer_in_the_same_paste():
    pem = (F / "p256-leaf.pem").read_text() + (F / "p256-issuer.pem").read_text()
    r = analyze_certificates(pem, now=NOW)
    assert any(f["priority"] == "P0" and "chains to" in f["message"] for f in r["findings"])
