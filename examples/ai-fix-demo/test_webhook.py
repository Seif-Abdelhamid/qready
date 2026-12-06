"""Targeted regression tests for webhook.py: the security behaviour a hash migration must keep.

Standard library only (``python -m unittest discover -s examples/ai-fix-demo``), so they run in a network-less
sandbox without installing anything.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import webhook

KEY = b"k" * 32
BODY = b'{"event": "payment.settled", "amount": 1200}'


class WebhookSignatureInvariants(unittest.TestCase):
    """A valid signature verifies; anything altered does not."""

    def test_round_trip(self):
        """A signature made by sign() is accepted by verify()."""
        self.assertTrue(webhook.verify(KEY, BODY, webhook.sign(KEY, BODY)))

    def test_tampered_body_is_rejected(self):
        """Changing one byte of the body must fail verification."""
        sig = webhook.sign(KEY, BODY)
        self.assertFalse(webhook.verify(KEY, BODY.replace(b"1200", b"9200"), sig))

    def test_tampered_signature_is_rejected(self):
        """Changing the signature must fail verification."""
        sig = webhook.sign(KEY, BODY)
        bad = ("0" if sig[0] != "0" else "1") + sig[1:]
        self.assertFalse(webhook.verify(KEY, BODY, bad))

    def test_wrong_key_is_rejected(self):
        """A signature made with another key must fail verification."""
        self.assertFalse(webhook.verify(KEY, BODY, webhook.sign(b"x" * 32, BODY)))

    def test_signature_depends_on_the_key(self):
        """The MAC is keyed: an empty or different key gives a different value."""
        self.assertNotEqual(webhook.sign(KEY, BODY), webhook.sign(b"", BODY))

    def test_strength_is_at_least_256_bits(self):
        """After migration the tag is at least 256 bits (64 hex characters); SHA-1 gave 160."""
        if os.environ.get("QREADY_EXPECT_MIGRATED") != "1":
            self.skipTest("set QREADY_EXPECT_MIGRATED=1 to require the migrated tag length")
        self.assertGreaterEqual(len(webhook.sign(KEY, BODY)), 64)


if __name__ == "__main__":
    unittest.main()
