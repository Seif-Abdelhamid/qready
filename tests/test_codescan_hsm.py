from pathlib import Path

from qready.algorithms import BROKEN, HYBRID, SAFE, VULNERABLE
from qready.codescan import scan, scan_text
from qready.hsm import list_token, parse_objects

F = Path(__file__).parent / "fixtures"


def by_loc(usages):
    return {f"{u.path}:{u.line}": u.algo for u in usages}


def test_fixture_tree_finds_every_planted_call_site():
    found = by_loc(scan(F / "code"))
    expected = {
        "payments.py:7": ("MD5", BROKEN),
        "payments.py:11": ("RSA-2048", VULNERABLE),
        "payments.py:15": ("X25519", VULNERABLE),
        "payments.py:19": ("ECDSA-P-384", VULNERABLE),
        "payments.py:23": ("Ed25519", VULNERABLE),
        "tls.go:14": ("RSA-1024", VULNERABLE),
        "tls.go:15": ("ECDSA-P-256", VULNERABLE),
        "tls.go:16": ("SHA-1", BROKEN),
        "tls.go:17": ("ML-KEM-768", SAFE),
        "tls.go:18": ("X25519MLKEM768", HYBRID),
        "Signer.java:5": ("RSA", VULNERABLE),
        "Signer.java:7": ("ECDSA", VULNERABLE),
        "Signer.java:8": ("SHA-1", BROKEN),
        "Signer.java:9": ("ML-DSA-65", SAFE),
        "Signer.java:10": ("X25519", VULNERABLE),
        "webcrypto.ts:3": ("RSA-4096", VULNERABLE),
        "webcrypto.ts:4": ("ECDSA-P-256", VULNERABLE),
        "webcrypto.ts:5": ("SHA-1", BROKEN),
        "webcrypto.ts:6": ("P-384", VULNERABLE),
    }
    assert {k: (v.name, v.status) for k, v in found.items()} == expected


def test_comments_are_ignored():
    assert scan_text("# hashlib.md5(x)\n    // nope", "python") == []
    assert scan_text("// md5.New()", "go") == []


def test_skip_dirs_symlinks_and_other_extensions(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text('createHash("md5")')
    (tmp_path / "ok.py").write_text("hashlib.sha1(b'x')")
    (tmp_path / "link.py").symlink_to(tmp_path / "ok.py")
    (tmp_path / "readme.md").write_text("hashlib.md5()")
    assert [(u.path, u.algo.name) for u in scan(tmp_path)] == [("ok.py", "SHA-1")]


def test_single_file_and_misc_patterns(tmp_path):
    f = tmp_path / "a.go"
    f.write_text("ecdh.P256()\necdh.X25519()\nmd5.Sum(b)\ndes.NewTripleDESCipher(k)\nrc4.NewCipher(k)\ned25519.GenerateKey(r)")
    names = [u.algo.name for u in scan(f)]
    assert names == ["P-256", "X25519", "MD5", "3DES", "RC4", "Ed25519"]
    js = scan_text(
        'createECDH("prime256v1"); generateKeyPairSync("ed25519"); createHash("md5");'
        ' subtle.generateKey({ name: "RSA-PSS", modulusLength: 3072 }); createCipheriv("des-ede3", k, iv);'
        ' subtle.generateKey({ name: "X25519" }); subtle.generateKey({ name: "Ed25519" });'
        ' subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" })',
        "js",
    )
    assert [u.algo.name for u in js] == [
        "P-256",
        "Ed25519",
        "MD5",
        "RSA-3072",
        "3DES",
        "X25519",
        "Ed25519",
        "ECDSA-P-521",
    ]
    java = scan_text(
        'KeyPairGenerator.getInstance("EC"); KeyPairGenerator.getInstance("Ed25519"); KeyAgreement.getInstance("DH");'
        ' KeyPairGenerator.getInstance("ML-KEM"); Signature.getInstance("SHA1withRSA"); Signature.getInstance("SHA256withRSA");'
        ' Signature.getInstance("Ed25519"); Cipher.getInstance("DES/CBC/PKCS5Padding"); Cipher.getInstance("RC4");'
        ' MessageDigest.getInstance("MD5"); KeyPairGenerator.getInstance("Foo")',
        "java",
    )
    assert [u.algo.name for u in java] == [
        "ECDSA",
        "Ed25519",
        "DH-2048",
        "ML-KEM-768",
        "SHA-1",
        "RSA",
        "Ed25519",
        "DES",
        "RC4",
        "MD5",
        "Foo",
    ]
    py = scan_text(
        "RSA.generate(1024)\nECC.generate(curve='P-256')\nDES.new(k)\nARC4.new(k)\n"
        "dsa.generate_private_key(key_size=2048)\nk.sign(d, ec.ECDSA(h))\npadding.OAEP(mgf)\nhashes.SHA1()\n"
        "hashes.MD5()\ndh.generate_parameters(2, 2048)\nk.exchange(ec.ECDH(), pub)\nec.generate_private_key(curve)",
        "python",
    )
    assert [u.algo.name for u in py] == [
        "RSA-1024",
        "ECDSA-P-256",
        "DES",
        "RC4",
        "DSA",
        "ECDSA",
        "RSA",
        "SHA-1",
        "MD5",
        "DH-2048",
        "ECDH",
        "ECDSA",
    ]
    go = scan_text(
        "rsa.SignPKCS1v15(r, k, h, d)\nrsa.VerifyPSS(k, h, d, s, o)\necdsa.SignASN1(r, k, d)\ned25519.Verify(k, m, s)",
        "go",
    )
    assert [u.algo.name for u in go] == ["RSA", "RSA", "ECDSA", "Ed25519"]


def test_pkcs11_listing():
    keys = parse_objects((F / "pkcs11_objects.txt").read_text())
    assert {k.label: k.algo.name for k in keys} == {
        "lab-signing-v1": "ECDSA-P-256",
        "lab-signing-v2": "ECDSA-P-256",
        "lab-rsa-3072": "RSA-3072",
    }
    assert all(k.sensitive and not k.extractable and k.local for k in keys)


def test_pkcs11_extractable_key_detected():
    listing = (
        "Private Key Object; RSA\n  label:      exported\n  ID:         09\n  Access:     extractable\n"
        "Public Key Object; RSA 1024 bits\n  label:      exported\n"
    )
    (k,) = parse_objects(listing)
    assert k.extractable and not k.sensitive and k.algo.name == "RSA-1024"


def test_list_token_needs_pin_env(monkeypatch):
    monkeypatch.delenv("QREADY_PKCS11_PIN", raising=False)
    monkeypatch.setenv("QREADY_PKCS11_PIN", "")
    try:
        list_token("/nonexistent.so", "t")
    except RuntimeError as exc:
        assert "QREADY_PKCS11_PIN" in str(exc)
    else:
        raise AssertionError("expected RuntimeError")


def test_cipher_names_are_not_all_des():
    js = "createCipheriv('rc4', k, '')\ncreateCipheriv('des-ede3-cbc', k, iv)\ncreateCipheriv('des-cbc', k, iv)\n"
    assert [u.algo.name for u in scan_text(js, "js")] == ["RC4", "3DES", "DES"]
    assert [u.algo.name for u in scan_text("DES3.new(k, DES3.MODE_CBC)\nDES.new(k, DES.MODE_ECB)\n", "python")] == ["3DES", "DES"]
    go = "des.NewTripleDESCipher(k)\ndes.NewCipher(k)\n"
    assert [u.algo.name for u in scan_text(go, "go")] == ["3DES", "DES"]


def test_declared_non_security_hash_is_tracked_not_p0():
    from qready.findings import code_findings

    src = "a = hashlib.sha1(data, usedforsecurity=False)\nb = hashlib.md5(data)\n"
    us = scan_text(src, "python")
    assert us[0].note == "usedforsecurity=False" and us[1].note == ""
    fs = code_findings(us)
    assert [f.priority for f in fs] == ["P3", "P0"]
    assert "declared non-security use" in fs[0].message and "NIST IR 8547" in fs[0].message


def test_list_token_keeps_pin_off_the_command_line(monkeypatch):
    import subprocess

    from qready import hsm

    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setenv("QREADY_PKCS11_PIN", "s3cret-pin")
    monkeypatch.setattr(hsm.shutil, "which", lambda _: "/usr/bin/pkcs11-tool")
    monkeypatch.setattr(hsm.subprocess, "run", fake_run)
    list_token("/lib/softhsm2.so", "t")
    assert "s3cret-pin" not in " ".join(seen["cmd"])
    assert seen["cmd"][seen["cmd"].index("--pin") + 1] == "env:QREADY_PKCS11_PIN"


PY_ALIASES = """
\"\"\"Docstring mentioning hashlib.md5(x) and rsa.generate_private_key() is not code.\"\"\"
from hashlib import md5 as legacy_hash
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa as r
import oqs

KEY_BITS = 4096
NOTE = "hashlib.sha1(b'x') inside a string"


def make():
    k = r.generate_private_key(
        public_exponent=65537,
        key_size=KEY_BITS,
    )
    d = ec.generate_private_key(
        ec.SECP521R1()
    )
    legacy_hash(b"x")
    k.sign(b"m", padding.PSS(mgf=None, salt_length=0), hashes.SHA256())
    algo = hashes.SHA1
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    return k, d, algo, kem
"""


def test_python_syntax_tree_scan():
    us = scan_text(PY_ALIASES, "python")
    got = [(u.line, u.algo.name, u.confidence) for u in us]
    assert got == [
        (13, "RSA-4096", "confirmed"),  # alias + multi-line call + module constant
        (17, "ECDSA-P-521", "confirmed"),  # curve on the next line
        (20, "MD5", "confirmed"),  # from-import alias
        (21, "RSA", "inferred"),  # deduced from the padding object
        (22, "SHA-1", "confirmed"),  # uncalled hash class reference
        (23, "ML-KEM-768", "confirmed"),  # liboqs
    ]
    assert us[3].note == "algorithm inferred from an RSA padding object"


def test_python_wrapper_with_same_name_is_not_crypto():
    assert scan_text("from mylib import rsa\nrsa.generate_private_key()\n", "python") == []


def test_python_unparseable_file_falls_back_to_patterns():
    us = scan_text("print 'py2'\nk = rsa.generate_private_key(key_size=1024)\n", "python")
    assert [(u.algo.name, u.confidence) for u in us] == [("RSA-1024", "pattern")]


def test_python_dh_group_size_and_unknown():
    us = scan_text(
        "from cryptography.hazmat.primitives.asymmetric import dh\n"
        "dh.generate_parameters(generator=2, key_size=1024)\ndh.generate_parameters(2, n)\n",
        "python",
    )
    assert [u.algo.name for u in us] == ["DH-1024", "DH"]
