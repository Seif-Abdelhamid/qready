"""Re-check the external facts qready's rules depend on, without changing any rule.

    python scripts/standards_watch.py [--json OUT]

Each entry names a fact encoded in qready, the primary source it was taken from, and phrases that must still
appear there. A missing phrase means the source changed and a person must review the rule (exit 1); an unreachable
source is only a warning (exit 0), because outages are common and say nothing about the standard. Nothing here edits
code or policy: deterministic rules change only through a reviewed commit.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime

WATCH = [
    {
        "fact": "NIST IR 8547 final: quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035",
        "used_in": "qready/algorithms.py transitions",
        "url": "https://csrc.nist.gov/pubs/ir/8547/final",
        "phrases": ["8547", "Transition to Post-Quantum Cryptography Standards"],
    },
    {
        "fact": "RFC 10024 defines X25519MLKEM768 for TLS 1.3",
        "used_in": "qready/iac.py, qready/migrate.py (hybrid group name)",
        "url": "https://www.rfc-editor.org/rfc/rfc10024.html",
        "phrases": ["X25519MLKEM768"],
    },
    {
        "fact": "AWS ELB: policies with PQ in the name offer hybrid post-quantum key exchange",
        "used_in": "qready/iac.py (aws_lb_listener)",
        "url": "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
        "phrases": ["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"],
    },
    {
        "fact": "AWS KMS ML-DSA key specs ML_DSA_44/65/87",
        "used_in": "qready/iac.py (aws_kms_key)",
        "url": "https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html",
        "phrases": ["ML_DSA_65"],
    },
    {
        "fact": "Google Cloud KMS post-quantum signing algorithms start with PQ_SIGN_",
        "used_in": "qready/iac.py (google_kms_crypto_key)",
        "url": "https://cloud.google.com/kms/docs/algorithms",
        "phrases": ["PQ_SIGN_ML_DSA_65"],
    },
]
UA = "qready-standards-watch (+https://github.com/Seif-Abdelhamid/qready)"


def fetch(url: str, timeout: int = 30) -> str:
    """GET a page as text (fixed https URLs from WATCH only)."""
    if not url.startswith("https://"):
        raise ValueError("https only")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})  # noqa: S310 - https checked
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310  # nosec B310 - fixed https URLs
        return r.read(3_000_000).decode("utf-8", errors="replace")


def check(entry: dict, get=fetch) -> dict:
    """One source: ok, changed (a phrase is gone) or unreachable."""
    row = {"fact": entry["fact"], "url": entry["url"], "used_in": entry["used_in"]}
    try:
        text = re.sub(r"\s+", " ", get(entry["url"]))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {**row, "status": "unreachable", "detail": str(exc)[:200]}
    missing = [p for p in entry["phrases"] if p not in text]
    if missing:
        return {**row, "status": "changed", "detail": "no longer contains: " + "; ".join(missing)}
    return {**row, "status": "ok", "detail": ""}


def main() -> int:
    """Check every source and print a table."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    args = ap.parse_args()
    rows = [check(e) for e in WATCH]
    for r in rows:
        print(
            f"{r['status']:<12} {r['fact']}\n             {r['url']}" + (f"\n             {r['detail']}" if r["detail"] else "")
        )
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"checked_at": datetime.now(UTC).isoformat(timespec="seconds"), "results": rows}, fh, indent=2)
    return 1 if any(r["status"] == "changed" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
