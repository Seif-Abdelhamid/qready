"""Signs outgoing webhook bodies and verifies them on the way back in.

Both sides live in this module: a signature is computed per request, sent in a header, checked by `verify`
within the same deployment and never stored, so the hash can change in one release.
"""

import hashlib
import hmac


def sign(secret: bytes, body: bytes) -> str:
    """Hex HMAC of the request body."""
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify(secret: bytes, body: bytes, signature: str) -> bool:
    """Constant-time check of a signature produced by `sign`."""
    return hmac.compare_digest(sign(secret, body), signature)
