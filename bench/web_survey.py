"""One-time TLS survey of the Tranco top-100 (authorized by the project owner, see README "Web survey").

For each site: qready's three handshakes (ML-KEM hybrid only, classical only, OpenSSL default) to
``<domain>:443``, falling back to ``www.<domain>:443`` if the bare domain does not complete a
handshake. Sequential, with a pause between sites; the same ClientHellos a modern browser sends.
No vulnerability testing. Output: one JSON record per site.

    python bench/web_survey.py top100.csv out.json --openssl /path/to/openssl-3.5+
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from datetime import UTC, datetime

from qready.tlsprobe import probe


def record(domain: str, rank: int, openssl: str) -> dict:
    for host in (domain, f"www.{domain}"):
        ep = probe(f"{host}:443", openssl=openssl, timeout=10)
        if ep.reachable:
            leaf = ep.chain[0] if ep.chain else None
            default = ep.handshakes.get("default")
            return {
                "rank": rank,
                "domain": domain,
                "host": host,
                "reachable": True,
                "pqc_supported": ep.pqc_supported,
                "pqc_group": ep.handshakes["pqc"].group if ep.pqc_supported else "",
                "default_group": default.group if default and default.ok else "",
                "protocol": default.protocol if default and default.ok else "",
                "leaf_key": leaf.key.name if leaf else "",
                "leaf_key_status": leaf.key.status if leaf else "",
                "leaf_sig": leaf.signature.name if leaf else "",
                "leaf_days_left": leaf.days_left() if leaf else None,
                "chain_len": len(ep.chain),
            }
    return {"rank": rank, "domain": domain, "host": "", "reachable": False}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tranco_csv")
    ap.add_argument("out")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--pause", type=float, default=1.0)
    args = ap.parse_args()
    with open(args.tranco_csv) as f:
        rows = [(int(r[0]), r[1]) for r in csv.reader(f)][:100]
    out = {"started": datetime.now(UTC).isoformat(), "sites": []}
    for rank, domain in rows:
        rec = record(domain, rank, args.openssl)
        out["sites"].append(rec)
        print(
            rank,
            domain,
            rec.get("host"),
            rec.get("pqc_supported"),
            rec.get("default_group"),
            rec.get("leaf_key"),
            flush=True,
        )
        time.sleep(args.pause)
    out["finished"] = datetime.now(UTC).isoformat()
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
