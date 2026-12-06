"""Payments API: every charge carries a signed token from auth (graph fixture)."""

import hashlib

from auth import issue


def receipt_id(blob: bytes) -> str:
    """Legacy receipt identifier."""
    return hashlib.md5(blob).hexdigest()


def charge(user: str, amount: int) -> dict:
    """Charge a user; the token proves who asked."""
    return {"token": issue(user), "amount": amount, "receipt": receipt_id(str(amount).encode())}
