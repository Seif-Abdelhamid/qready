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
        "DH",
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


def test_hash_passed_to_hmac_is_found_and_rated_p2_not_p0():
    from qready.findings import code_findings

    src = (
        "import hashlib, hmac\n"
        "a = hmac.new(k, m, hashlib.sha1).hexdigest()\n"
        "b = hmac.new(k, m, digestmod=hashlib.md5)\n"
        "c = hmac.digest(k, m, hashlib.sha256)\n"
        "table = {'sha1': hashlib.sha1}\n"
        "d = hashlib.sha1(m)\n"
    )
    us = scan_text(src, "python")
    assert [(u.line, u.algo.name, u.note) for u in us] == [
        (2, "SHA-1", "hmac"),
        (3, "MD5", "hmac"),
        (5, "SHA-1", ""),
        (6, "SHA-1", ""),
    ]
    assert [f.priority for f in code_findings(us)] == ["P2", "P2", "P0", "P0"]
    assert "HMAC" in code_findings(us)[0].message


def test_rules_v8_cbomkit_gaps():
    # sites found by CBOMkit and missed by v7.1 (bench/RESULTS.md, backlog B14)
    py = (
        "from cryptography.hazmat.primitives.asymmetric import rsa, dsa\n"
        "pub = rsa.RSAPublicNumbers(e, n)\n"
        "priv = rsa.RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, pub)\n"
        "d = dsa.DSAPublicNumbers(y, params)\n"
    )
    assert [(u.line, u.algo.name) for u in scan_text(py, "python")] == [(2, "RSA"), (3, "RSA"), (4, "DSA")]
    java = (
        'KeyFactory kf = KeyFactory.getInstance("EC");\n'
        "signature = new Ed25519Signer();\n"
        "signature = new Ed448Signer(new byte[0]);\n"
        'cipher = Cipher.getInstance("Blowfish/CBC/NoPadding");\n'
        'Mac mac = Mac.getInstance("HmacSHA1");\n'
    )
    us = scan_text(java, "java")
    assert [u.algo.name for u in us] == ["ECDSA", "Ed25519", "Ed448", "Blowfish", "SHA-1"]
    from qready.findings import code_findings

    assert us[-1].note == "hmac" and code_findings(us[-1:])[0].priority == "P2"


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


# ---- rules v5 (B12: API gaps found in held-out-2; B11: algorithm names in string literals) ----


def test_go_rules_v5():
    go = (
        "rsa.EncryptPKCS1v15(r, pub, m)\n"
        "rsa.DecryptPKCS1v15SessionKey(r, priv, c, k)\n"
        "ecdsa.GenerateKey(pub.Curve, r)\n"
        "ed25519.NewKeyFromSeed(seed)\n"
        "k, _ := hpke.MLKEM768X25519().GenerateKey()\n"
        "hpke.MLKEM768P256().NewPublicKey(b)\n"
        "dk, _ := mlkem.GenerateKey1024()\n"
    )
    got = [(u.algo.name, u.algo.status) for u in scan_text(go, "go")]
    assert got == [
        ("RSA", VULNERABLE),
        ("RSA", VULNERABLE),
        ("ECDSA", VULNERABLE),
        ("Ed25519", VULNERABLE),
        ("X25519MLKEM768", HYBRID),
        ("SecP256r1MLKEM768", HYBRID),
        ("ML-KEM-1024", SAFE),
    ]


def test_js_rules_v5():
    js = (
        "generateKeyPairSync('x25519')\n"
        "generateKeyPair('ed448', cb)\n"
        "createDiffieHellman(prime, gen)\n"
        "createDiffieHellmanGroup('modp14')\n"
        "createDiffieHellmanGroup(name)\n"
    )
    assert [u.algo.name for u in scan_text(js, "js")] == ["X25519", "Ed448", "DH", "DH-2048", "DH"]


def test_java_dh_size_is_not_guessed():
    assert [u.algo.name for u in scan_text('KeyAgreement.getInstance("DH", p);', "java")] == ["DH"]


def test_string_literal_algorithm_names_are_inferred_evidence():
    java = (
        'super("SHA1withRSA", KeyType.RSA);\n'
        'new SignatureECDSA("SHA256withECDSA", t);\n'
        'private static final String ALGORITHM = "X25519";\n'
        'md5 = getMessageDigest("MD5");\n'
        'MessageDigest.getInstance("MD5");\n'  # already a direct hit: no second, literal-only usage
        'log.info("RSA keys are fine");\n'  # not an exact algorithm literal
    )
    us = scan_text(java, "java")
    assert [(u.line, u.algo.name, u.confidence) for u in us] == [
        (1, "SHA-1", "inferred"),
        (2, "ECDSA", "inferred"),
        (3, "X25519", "inferred"),
        (4, "MD5", "inferred"),
        (5, "MD5", "pattern"),
    ]
    assert us[0].note == "algorithm named in a string literal"


def test_python_literals_skip_docstrings_and_existing_hits():
    py = (
        '"""Supports ARC4 and "MD5" for legacy peers."""\n'
        "_ciphers = (('arcfour', 'ARC4', None), ('des3-cbc', 'TripleDES', CBC))\n"
        "import hashlib\nhashlib.new('md5')\n"
    )
    us = scan_text(py, "python")
    assert [(u.line, u.algo.name, u.confidence) for u in us] == [
        (2, "RC4", "inferred"),
        (2, "3DES", "inferred"),
        (4, "MD5", "confirmed"),
    ]


def test_js_webcrypto_and_pq_literals():
    js = "const alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };\nconst kem = 'ML-KEM-768';\n"
    assert [(u.algo.name, u.confidence) for u in scan_text(js, "js")] == [("RSA", "inferred"), ("ML-KEM-768", "inferred")]


def test_python_jwk_curve_names_are_not_literal_evidence():
    py = "if key['crv'] in ['Ed25519', 'Ed448']:\n    alg = 'EdDSA'\nkem = 'ML-KEM-768'\n"
    assert [(u.line, u.algo.name) for u in scan_text(py, "python")] == [(3, "ML-KEM-768")]


# ---- rules v6 (gaps found in held-out-3): ML-DSA/ML-KEM everywhere, Java name bugs, JS createSign ----


def test_go_mldsa_and_mlkem_constructors():
    go = (
        "key, err := mldsa.NewPublicKey(params, pub)\n"
        "err = mldsa.Verify(key, data, sig, nil)\n"
        "return mldsa.MLDSA65(), true\n"
        "ek, _ := mlkem.NewEncapsulationKey768(b)\n"
    )
    got = [(u.algo.name, u.algo.status) for u in scan_text(go, "go")]
    assert got == [("ML-DSA", SAFE), ("ML-DSA", SAFE), ("ML-DSA-65", SAFE), ("ML-KEM-768", SAFE)]


def test_python_pyca_mldsa_and_eddsa_public_keys():
    py = (
        "from cryptography.hazmat.primitives.asymmetric import ed25519, ed448, mldsa\n"
        "pk = mldsa.MLDSA44PublicKey.from_public_bytes(b)\n"
        "sk = mldsa.MLDSA87PrivateKey.generate()\n"
        "ed25519.Ed25519PublicKey.from_public_bytes(b).verify(s, m)\n"
        "ed448.Ed448PublicKey.from_public_bytes(b).verify(s, m)\n"
    )
    got = [(u.line, u.algo.name, u.confidence) for u in scan_text(py, "python")]
    assert got == [
        (2, "ML-DSA-44", "confirmed"),
        (3, "ML-DSA-87", "confirmed"),
        (4, "Ed25519", "confirmed"),
        (5, "Ed448", "confirmed"),
    ]


def test_java_pq_and_name_fixes():
    java = (
        "MLKEMKeyPairGenerator kpg = new MLKEMKeyPairGenerator();\n"
        "params = MLKEMParameters.ml_kem_1024;\n"
        "params = MLDSAParameters.ml_dsa_65;\n"
        'KEM kem = KEM.getInstance("ML-KEM");\n'
        'cipher = Cipher.getInstance("DESede/CBC/NoPadding");\n'
        'myKeyAgree = KeyAgreement.getInstance("ECDH");\n'
        'myKeyAgree = KeyAgreement.getInstance("XDH");\n'
        'signature = Signature.getInstance("EdDSA");\n'
        'config.put("mlkem768x25519-sha256", "com.x.DH25519MLKEM768");\n'
    )
    assert [u.algo.name for u in scan_text(java, "java")] == [
        "ML-KEM",
        "ML-KEM-1024",
        "ML-DSA-65",
        "ML-KEM",
        "3DES",
        "ECDH",
        "XDH",
        "EdDSA",
        "X25519MLKEM768",
    ]


def test_js_create_sign_with_visible_family():
    js = "crypto.createSign('RSA-SHA256')\ncrypto.createSign(('rsa-' + hashAlgo).toUpperCase())\ncrypto.createSign('SHA256')\n"
    assert [u.algo.name for u in scan_text(js, "js")] == ["RSA", "RSA"]


# ---- rules v7 (gaps found in held-out-4) ----


def test_go_skips_string_contents_and_duplicate_mldsa():
    go = 'return nil, fmt.Errorf("ed25519.GenerateKey() failed: %v", err)\nprivKey, err := mldsa.GenerateKey(mldsa.MLDSA44())\n'
    assert [u.algo.name for u in scan_text(go, "go")] == ["ML-DSA-44"]


def test_go_xwing_tink_and_elliptic():
    go = (
        "return xwing.Encapsulate(recipientPubKey)\n"
        "return ecdsa.NewParameters(ecdsa.NistP384, ecdsa.SHA384, ecdsa.DER, ecdsa.VariantNoPrefix)\n"
        "return ed25519.NewSigner(k, internalapi.Token{})\n"
        "return mldsa.NewParameters(mldsa.MLDSA87, mldsa.VariantNoPrefix)\n"
        "v, err := mldsa.NewVerifier(pk, internalapi.Token{})\n"
        "p, x, y, err := elliptic.GenerateKey(c, rand.Reader)\n"
    )
    got = [(u.algo.name, u.algo.status) for u in scan_text(go, "go")]
    assert got == [
        ("X-Wing", HYBRID),
        ("ECDSA-P-384", VULNERABLE),
        ("Ed25519", VULNERABLE),
        ("ML-DSA-87", SAFE),
        ("ML-DSA", SAFE),
        ("ECDSA", VULNERABLE),
    ]


def test_md4_and_pyca_legacy_ciphers():
    assert [u.algo.name for u in scan_text('md4 = securityProvider.getDigest("MD4");', "java")] == ["MD4"]
    py = (
        "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\n"
        "from cryptography.hazmat.primitives.ciphers import algorithms\n"
        "TripleDES(key)\nalgorithms.ARC4(key)\nimport hashlib\nhashlib.new('md4', b'x')\n"
    )
    got = [(u.algo.name, u.algo.status) for u in scan_text(py, "python")]
    assert got == [("3DES", BROKEN), ("RC4", BROKEN), ("MD4", BROKEN)]


def test_calls_split_across_lines_are_one_match():
    """Pattern languages are matched per statement: a call split over lines is found once, on its first line."""
    java = (
        'KeyPairGenerator kpg = KeyPairGenerator.getInstance(\n        "RSA");\nx = 1; // KeyPairGenerator.getInstance("DSA")\n'
    )
    assert [(u.line, u.algo.name) for u in scan_text(java, "java")] == [(1, "RSA")]
    go = 'k, err := rsa.GenerateKey(\n\trand.Reader,\n\t1024)\nfmt.Println("rsa.GenerateKey(")\n'
    assert [(u.line, u.algo.name) for u in scan_text(go, "go")] == [(1, "RSA-1024")]
    js = "crypto.generateKeyPairSync(\n  'rsa',\n  { modulusLength: 1024 })\n"
    assert [(u.line, u.algo.name) for u in scan_text(js, "js")] == [(1, "RSA-1024")]


def test_key_type_checks_are_not_algorithm_choices():
    """A literal compared with key.asymmetricKeyType is skipped; a switch over algorithm names is still counted."""
    js = "if (['rsa', 'rsa-pss'].includes(key.asymmetricKeyType)) {}\n"
    assert scan_text(js, "js") == []
    dispatch = "switch (alg) {\n  case 'RSA-PSS':\n    return verifyPss(key)\n}\n"
    assert [u.algo.name for u in scan_text(dispatch, "js")] == ["RSA"]
    java = 'return new RSAAlgorithm("PS256", "RSASSA-PSS", params, keyProvider);\n'
    assert [u.algo.name for u in scan_text(java, "java")] == ["RSA"]


def test_block_comments_do_not_create_crypto_findings():
    for language, call in (
        ("go", "md5.Sum(data)"),
        ("java", 'MessageDigest.getInstance("MD5")'),
        ("js", 'crypto.createHash("md5")'),
    ):
        source = f"/* {call}\n{call}\n*/\n{call}\n"
        assert [u.line for u in scan_text(source, language)] == [4]
        assert not scan_text(f"/* {call}", language)


def test_comment_markers_inside_strings_do_not_hide_real_calls():
    source = 'const label = "/*";\ncrypto.createHash("md5");\n'
    assert [u.line for u in scan_text(source, "js")] == [2]
