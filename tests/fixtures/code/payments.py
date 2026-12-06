import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519


def legacy_checksum(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()  # planted: MD5


def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def session_key():
    return x25519.X25519PrivateKey.generate()


def device_key():
    return ec.generate_private_key(ec.SECP384R1())


def audit_key():
    return ed25519.Ed25519PrivateKey.generate()


# hashlib.sha1(b"commented out") must not be reported
