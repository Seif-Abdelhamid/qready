"""Compare qready's source scanner with IBM's CBOMkit (sonar-cryptography) on the labelled benchmark projects.

    python bench/compare_cbomkit.py --cbomkit DIR [--review bench/reviews/cbomkit-review.json]
                                    [--json FILE]

Inputs:
- one CBOMkit CBOM per project at <--cbomkit>/<project>/cbom.json, produced by the official image
  ``ghcr.io/cbomkit/cbomkit-action:v2.3.0`` (see bench/RESULTS.md for the exact command);
- qready's committed labels (bench/labels/<project>.json);
- a hand review of every CBOMkit site the labels do not already classify (--review). Sites without a review
  entry are printed and make the run fail, so the comparison never silently counts unreviewed hits.

Scope, kept identical for both tools:
- Python, Java and Go files outside paths containing "test" (CBOMkit scans no JavaScript; qready's labels skip tests);
- the assets qready is built to report: quantum-vulnerable public-key algorithms, classically broken or deprecated
  algorithms, and post-quantum algorithms. Strong symmetric primitives (AES, SHA-2/3, HMAC-SHA-2, ChaCha20,
  HKDF, PBKDF2, ...) are counted separately for CBOMkit and excluded from the head-to-head numbers, because qready
  deliberately does not inventory them.

A *site* is a file and line. Ground truth for a project is the union of
- qready's labelled true hits and audit ``miss``/``indirect`` lines (algorithm visible at the call site),
- audit ``generic``/``wrapper`` lines (real crypto whose algorithm is not visible at the call site), and
- CBOMkit-only lines the review marks ``tp`` (a review entry with ``same_as`` is the same statement as a labelled
  site, reported on another of its lines, and counts as that site).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANG = {".py": "python", ".java": "java", ".go": "go"}

# CBOMkit component names that fall inside qready's scope (public-key, weak/deprecated, post-quantum)
IN_SCOPE = re.compile(
    r"^(RSA|RSASSA|RSAES|DSA|DH|FFDH|ECDH|ECDSA|EdDSA|Ed25519|Ed448|X25519|X448|EC|ECIES|SECP|P-|brainpool|"
    r"MD2|MD4|MD5|SHA-?1\b|SHA1|DES|3DES|TDEA|DESede|TripleDES|RC2|RC4|ARCFOUR|Blowfish|IDEA|"
    r"ML-KEM|ML-DSA|SLH-DSA|Kyber|Dilithium|SPHINCS|Falcon|FN-DSA|X-Wing|HMAC-SHA-?1\b|HMAC-MD5|PBKDF1)",
    re.I,
)


def in_scope(name: str) -> bool:
    """True when a CBOMkit asset name is one qready is built to report."""
    return bool(IN_SCOPE.match(name.strip()))


def cbomkit_sites(cbom: dict) -> dict[str, set[str]]:
    """{"path:line": {asset names}} for every occurrence in a CBOMkit CBOM (paths relative to the project)."""
    out: dict[str, set[str]] = defaultdict(set)
    for c in cbom.get("components", []):
        for occ in (c.get("evidence") or {}).get("occurrences", []):
            loc = re.sub(r"^/?ws/", "", occ.get("location", ""))
            if Path(loc).suffix in LANG and "test" not in loc.lower() and occ.get("line"):
                out[f"{loc}:{occ['line']}"].add(c.get("name", "?"))
    return out


def _locs(entries) -> set[str]:
    return {e["loc"] for e in entries} if isinstance(entries, list) else set()


def compare(label: dict, cbom: dict, review: dict[str, dict]) -> tuple[dict, list[dict]]:
    """Per-project counts, plus the CBOMkit sites that still need a review entry."""
    project = label["project"]
    hits = {h["loc"]: h for h in label["hits"]}
    q_tp = {loc for loc, h in hits.items() if h["label"] in ("tp", "tp-mislabeled")}
    q_fp = {loc for loc, h in hits.items() if h["label"] == "fp"}
    audit = label["audit"]
    visible = q_tp | _locs(audit.get("miss")) | _locs(audit.get("indirect"))
    hidden = _locs(audit.get("generic")) | _locs(audit.get("wrapper"))

    sites = cbomkit_sites(cbom)
    scoped = {loc: names for loc, names in sites.items() if any(in_scope(n) for n in names)}
    strong_only = len(sites) - len(scoped)
    pending, ck_tp, ck_fp, ck_new_tp, ck_mis = [], set(), set(), set(), set()
    for loc in scoped:
        if loc in visible or loc in hidden:
            ck_tp.add(loc)
        elif loc in q_fp:
            ck_fp.add(loc)
        else:
            r = review.get(f"{project}/{loc}")
            if r is not None and r.get("same_as") in visible | hidden:
                ck_tp.add(r["same_as"])  # the same statement as a labelled site, reported on another line
                continue
            if r is None:
                pending.append({"key": f"{project}/{loc}", "assets": sorted(scoped[loc])})
            elif r["label"] in ("tp", "tp-mislabeled"):
                ck_tp.add(loc)
                ck_new_tp.add(loc)
                if r["label"] == "tp-mislabeled":
                    ck_mis.add(loc)
            else:
                ck_fp.add(loc)
    truth = visible | hidden | ck_new_tp
    row = {
        "project": project,
        "language": label.get("language", ""),
        "truth_sites": len(truth),
        "qready": {"hits": len(q_tp) + len(q_fp), "tp": len(q_tp), "fp": len(q_fp), "found": len(q_tp & truth)},
        "cbomkit": {
            "hits": len(scoped),
            "tp": len(ck_tp),
            "fp": len(ck_fp),
            "found": len(ck_tp & truth),
            "only_cbomkit": len(ck_tp - q_tp),
            "mislabeled": len(ck_mis),
            "strong_symmetric_sites": strong_only,
        },
        "both": len(q_tp & ck_tp),
        "only_qready": len(q_tp - ck_tp),
    }
    return row, pending


def summarize(rows: list[dict]) -> dict:
    """Totals and rates over all rows."""
    tot: Counter = Counter()
    for r in rows:
        tot["truth"] += r["truth_sites"]
        tot["both"] += r["both"]
        tot["only_qready"] += r["only_qready"]
        for tool in ("qready", "cbomkit"):
            for k, v in r[tool].items():
                tot[f"{tool}_{k}"] += v

    def rate(a: int, b: int) -> float | None:
        return round(100 * a / b, 1) if b else None

    return {
        "projects": len(rows),
        "truth_sites": tot["truth"],
        "qready": {
            "precision": rate(tot["qready_tp"], tot["qready_hits"]),
            "recall": rate(tot["qready_found"], tot["truth"]),
            "hits": tot["qready_hits"],
        },
        "cbomkit": {
            "precision": rate(tot["cbomkit_tp"], tot["cbomkit_hits"]),
            "recall": rate(tot["cbomkit_found"], tot["truth"]),
            "hits": tot["cbomkit_hits"],
            "mislabeled": tot["cbomkit_mislabeled"],
            "strong_symmetric_sites_excluded": tot["cbomkit_strong_symmetric_sites"],
        },
        "found_by_both": tot["both"],
        "only_qready": tot["only_qready"],
        "only_cbomkit": tot["cbomkit_only_cbomkit"],
        "union_recall": rate(tot["both"] + tot["only_qready"] + tot["cbomkit_only_cbomkit"], tot["truth"]),
    }


def main() -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--cbomkit", type=Path, required=True, help="directory with <project>/cbom.json")
    ap.add_argument("--review", type=Path, default=HERE / "reviews" / "cbomkit-review.json")
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    review = json.loads(args.review.read_text())["sites"] if args.review.exists() else {}
    releases = {r["name"]: r for r in json.loads((HERE / "releases.json").read_text())}
    rows, pending = [], []
    for lab_file in sorted((HERE / "labels").glob("*.json")):
        label = json.loads(lab_file.read_text())
        name = label["project"]
        cbom_file = args.cbomkit / name / "cbom.json"
        if not cbom_file.exists() or releases.get(name, {}).get("language") not in ("python", "java", "go"):
            continue
        label["language"] = releases[name]["language"]
        row, todo = compare(label, json.loads(cbom_file.read_text()), review)
        rows.append(row)
        pending += todo
    if pending:
        print(f"{len(pending)} CBOMkit sites need a review entry in {args.review}:", file=sys.stderr)
        for p in pending:
            print(f"  {p['key']}  {', '.join(p['assets'])}", file=sys.stderr)
        return 1
    summary = summarize(rows)
    for r in rows:
        q, c = r["qready"], r["cbomkit"]
        print(
            f"{r['project']:<16} {r['language']:<7} truth {r['truth_sites']:>3} | qready {q['tp']:>3}/{q['hits']:<3} "
            f"| CBOMkit {c['tp']:>3}/{c['hits']:<3} | both {r['both']:>3} only-q {r['only_qready']:>3} "
            f"only-ck {c['only_cbomkit']:>3}"
        )
    print(json.dumps(summary, indent=1))
    if args.json:
        args.json.write_text(json.dumps({"summary": summary, "projects": rows}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
