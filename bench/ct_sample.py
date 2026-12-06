"""Sample the newest entries of a public Certificate Transparency log and classify them with qready.

Reads public log data only (RFC 6962 get-sth / get-entries); no website is contacted.

    python bench/ct_sample.py https://ct.cloudflare.com/logs/nimbus2026/ 4000 out.json

Needs the ``cryptography`` package (bench-only; qready itself has no dependencies).
"""

from __future__ import annotations

import base64
import json
import sys
import time
import urllib.request
from collections import Counter
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from qready.algorithms import classify_public_key, classify_signature

BATCH = 256


def get(url: str) -> dict:
    if not url.startswith("https://"):
        raise SystemExit("https only")
    # B310/S310: scheme checked above (https only)
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310  # nosec B310
        return json.loads(r.read())


def leaf_cert(entry: dict) -> bytes:
    leaf = base64.b64decode(entry["leaf_input"])
    entry_type = int.from_bytes(leaf[10:12], "big")
    if entry_type == 0:  # x509_entry: 3-byte length + DER
        n = int.from_bytes(leaf[12:15], "big")
        return leaf[15 : 15 + n]
    extra = base64.b64decode(entry["extra_data"])  # precert_entry: pre_certificate first
    n = int.from_bytes(extra[0:3], "big")
    return extra[3 : 3 + n]


def key_info(cert: x509.Certificate) -> tuple[str, int | None, str]:
    try:
        pk = cert.public_key()
    except Exception:  # unsupported (e.g. ML-DSA in this cryptography version)
        return cert.public_key_algorithm_oid.dotted_string, None, ""
    if isinstance(pk, rsa.RSAPublicKey):
        return "rsa", pk.key_size, ""
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return "ec", pk.key_size, pk.curve.name
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "ed25519", None, ""
    if isinstance(pk, ed448.Ed448PublicKey):
        return "ed448", None, ""
    if isinstance(pk, dsa.DSAPublicKey):
        return "dsa", pk.key_size, ""
    return type(pk).__name__, None, ""


def main() -> None:
    log, want, out = sys.argv[1].rstrip("/") + "/", int(sys.argv[2]), sys.argv[3]
    sth = get(log + "ct/v1/get-sth")
    end = sth["tree_size"] - 1
    start = max(0, end - want + 1)
    keys, sigs, statuses, lifetimes = Counter(), Counter(), Counter(), Counter()
    total = parse_fail = 0
    i = start
    while i <= end:
        data = get(f"{log}ct/v1/get-entries?start={i}&end={min(i + BATCH - 1, end)}")
        entries = data["entries"]
        if not entries:
            break
        for e in entries:
            total += 1
            try:
                cert = x509.load_der_x509_certificate(leaf_cert(e))
            except Exception:
                parse_fail += 1
                continue
            alg, size, curve = key_info(cert)
            k = classify_public_key(alg, size, curve)
            s = classify_signature(cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string)
            keys[k.name] += 1
            sigs[s.family] += 1
            statuses[k.status] += 1
            days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
            lifetimes[
                "<=47 days" if days <= 47 else "<=100 days" if days <= 100 else "<=200 days" if days <= 200 else ">200 days"
            ] += 1
        i += len(entries)
        time.sleep(0.2)
    result = {
        "log": log,
        "tree_size": sth["tree_size"],
        "sth_timestamp": datetime.fromtimestamp(sth["timestamp"] / 1000, UTC).isoformat(),
        "range": [start, i - 1],
        "entries": total,
        "parse_failures": parse_fail,
        "leaf_keys": keys.most_common(),
        "signature_families": sigs.most_common(),
        "key_status": statuses.most_common(),
        "validity": lifetimes.most_common(),
    }
    with open(out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
