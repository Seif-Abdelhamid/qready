"""Token signing for the payments service (graph fixture)."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_token(claims: bytes) -> bytes:
    """RSA-PSS signature over the claims."""
    return _KEY.sign(claims, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())


def issue(user: str) -> bytes:
    """Sign a token for a user."""
    return sign_token(user.encode())
