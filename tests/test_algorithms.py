import pytest

from qready.algorithms import (
    BROKEN,
    HYBRID,
    SAFE,
    SYMMETRIC,
    UNKNOWN,
    VULNERABLE,
    classify_group,
    classify_public_key,
    classify_signature,
    classify_symmetric,
    ecc_bits,
    ir8547_transition,
    needs_migration,
    rsa_bits,
)


@pytest.mark.parametrize(
    ("modulus", "bits"),
    [(1024, 80), (2048, 112), (3072, 128), (4096, 128), (7680, 192), (15360, 256), (512, 0)],
)
def test_rsa_strength_follows_sp800_57(modulus, bits):
    assert rsa_bits(modulus) == bits


@pytest.mark.parametrize(("order", "bits"), [(160, 80), (224, 112), (256, 128), (384, 192), (521, 256), (100, 0)])
def test_ecc_strength_follows_sp800_57(order, bits):
    assert ecc_bits(order) == bits


def test_ir8547_transition_text():
    # NIST IR 8547 final (Oct 2026), Tables 2 and 4: every quantum-vulnerable scheme at >= 112-bit
    # strength is deprecated after 2030 and disallowed after 2035 (the 2024 draft spared >= 128-bit
    # keys the 2030 deprecation)
    for bits in (112, 128, 192, 256, None):
        assert ir8547_transition(bits) == "deprecated after 2030, disallowed after 2035 (NIST IR 8547)"
    assert ir8547_transition(80).startswith("already disallowed")


def test_rsa_and_ecdsa_keys_are_quantum_vulnerable():
    rsa = classify_public_key("rsaEncryption", 2048)
    assert (rsa.name, rsa.status, rsa.classical_bits, rsa.nist_category) == ("RSA-2048", VULNERABLE, 112, 0)
    ec = classify_public_key("id-ecPublicKey", 256, "prime256v1")
    assert (ec.name, ec.curve, ec.classical_bits) == ("ECDSA-P-256", "P-256", 128)
    assert classify_public_key("ec").name == "ECDSA"
    assert classify_public_key("ED25519").family == "EdDSA"
    assert classify_public_key("dsaEncryption", 2048).status == VULNERABLE


@pytest.mark.parametrize(("alg", "cat"), [("ML-DSA-44", 2), ("ML-DSA-65", 3), ("ML-DSA-87", 5), ("mldsa65", 3)])
def test_ml_dsa_categories_follow_fips204(alg, cat):
    a = classify_public_key(alg)
    assert a.status == SAFE and a.nist_category == cat and a.family == "ML-DSA"


def test_slh_dsa_and_ml_kem_keys():
    slh = classify_public_key("SLH-DSA-SHA2-128s")
    assert slh.status == SAFE and slh.nist_category == 1 and slh.name == "SLH-DSA-SHA2-128s"
    kem = classify_public_key("ML-KEM-1024")
    assert kem.status == SAFE and kem.nist_category == 5


def test_unknown_key_is_reported_not_guessed():
    a = classify_public_key("GOST2012")
    assert a.status == UNKNOWN and not needs_migration(a)


@pytest.mark.parametrize(
    ("group", "status", "cat"),
    [
        ("X25519MLKEM768", HYBRID, 3),
        ("SecP256r1MLKEM768", HYBRID, 3),
        ("SecP384r1MLKEM1024", HYBRID, 5),
        ("MLKEM768", SAFE, 3),
        ("X25519", VULNERABLE, 0),
        ("prime256v1", VULNERABLE, 0),
        ("ffdhe2048", VULNERABLE, 0),
        ("DH-2048", VULNERABLE, 0),
        ("brainpool", UNKNOWN, 0),
    ],
)
def test_group_classification(group, status, cat):
    a = classify_group(group)
    assert a.status == status and a.nist_category == cat


def test_signature_algorithms():
    assert classify_signature("sha1WithRSAEncryption").status == BROKEN
    assert classify_signature("ecdsa-with-SHA1").status == BROKEN
    assert classify_signature("sha256WithRSAEncryption").status == VULNERABLE
    assert classify_signature("ecdsa-with-SHA384").family == "ECDSA"
    assert classify_signature("ML-DSA-65").status == SAFE
    assert classify_signature("ED25519").status == VULNERABLE


def test_symmetric_and_hashes():
    assert classify_symmetric("md5").status == BROKEN
    assert classify_symmetric("sha256").status == SYMMETRIC
    assert not needs_migration(classify_symmetric("aes-gcm"))
    assert needs_migration(classify_symmetric("des"))


def test_xwing_and_md4():
    from qready.algorithms import HYBRID, classify_group, classify_symmetric

    x = classify_group("X-Wing")
    assert x.status == HYBRID and x.nist_category == 3 and x.parameter_set == "ML-KEM-768"
    assert classify_symmetric("md4").status == "classically-broken"


def test_pq_oids_classify_without_openssl_names():
    # OpenSSL < 3.5 prints the OID instead of "ML-DSA-65"; the catalogue must still recognise it
    from qready.algorithms import SAFE

    assert classify_public_key("2.16.840.1.101.3.4.3.18").name == "ML-DSA-65"
    assert classify_public_key("2.16.840.1.101.3.4.3.18").status == SAFE
    assert classify_signature("2.16.840.1.101.3.4.3.31").name == "SLH-DSA-SHAKE-256f"
    assert classify_public_key("2.16.840.1.101.3.4.4.2").name == "ML-KEM-768"
