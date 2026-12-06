"""Recompute source-scanner precision and recall from the committed labels in bench/labels/.

    python bench/evaluate.py [--workdir DIR] [--set held-out-2]

For each labelled project: download the pinned tarball (SHA-256 verified, see run.py), scan it, and match every
call site outside test paths to its label. The run fails if the scanner's output and the labels disagree (an
unlabelled hit, or a labelled hit that is gone), so labels can never silently go stale when rules change.

Label meanings (bench/labels/*.json):

- hits[].label: ``tp`` (real crypto operation or algorithm choice, algorithm reported correctly),
  ``tp-mislabeled`` (real, but the algorithm family or size is wrong), ``fp`` (not a crypto operation).
- audit: lines from a broader per-language grep that the scanner did *not* report, classified by hand as
  ``miss`` (in scope: the API and algorithm are visible at the call site), ``indirect`` (a weak or
  quantum-vulnerable algorithm named only as a string literal or table entry passed to a wrapper),
  ``wrapper`` (a project-internal wrapper whose underlying primitive call is already a hit), ``generic``
  (a crypto call whose algorithm is not visible at the call site, e.g. ``key.sign(...)``), ``out`` (not
  crypto, strong symmetric primitives, imports, parsing, type checks).

Metrics: precision = (tp + tp-mislabeled) / hits; strict precision = tp / hits; recall = found / (found +
miss); recall incl. indirect = found / (found + miss + indirect). ``generic`` calls are out of reach for a
call-site scanner by design and are reported as a count, not folded into recall.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from run import fetch  # noqa: E402

from qready.codescan import scan  # noqa: E402


def evaluate(label: dict, root: Path, language: str) -> dict:
    """Metrics for one project; raises SystemExit if labels and scanner output disagree."""
    got = Counter((f"{u.path}:{u.line}", u.algo.name, u.language) for u in scan(root) if "test" not in u.path.lower())
    want = Counter((h["loc"], h["algo"]) for h in label["hits"])
    got2 = Counter({(loc, algo): n for (loc, algo, _), n in got.items()})
    if got2 != want:
        extra, gone = got2 - want, want - got2
        raise SystemExit(f"{label['project']}: labels are stale. unlabelled hits {dict(extra)}; missing hits {dict(gone)}")
    lab = Counter(h["label"] for h in label["hits"])
    a = label["audit"]
    return {
        "project": label["project"],
        "language": language,
        "hits": sum(lab.values()),
        "tp": lab["tp"],
        "mislabeled": lab["tp-mislabeled"],
        "fp": lab["fp"],
        "miss": len(a["miss"]),
        "indirect": len(a["indirect"]),
        "wrapper": len(a["wrapper"]),
        "generic": len(a["generic"]),
    }


def summarize(rows: list[dict]) -> dict:
    """Totals and the derived ratios."""
    t = {k: sum(r[k] for r in rows) for k in ("hits", "tp", "mislabeled", "fp", "miss", "indirect", "wrapper", "generic")}
    found = t["tp"] + t["mislabeled"]
    t["precision"] = found / t["hits"] if t["hits"] else None
    t["strict_precision"] = t["tp"] / t["hits"] if t["hits"] else None
    t["recall"] = found / (found + t["miss"]) if found + t["miss"] else None
    t["recall_incl_indirect"] = found / (found + t["miss"] + t["indirect"]) if found + t["miss"] + t["indirect"] else None
    return t


def pct(x: float | None) -> str:
    """Percentage with one decimal, or "-"."""
    return "-" if x is None else f"{100 * x:.1f}%"


def main() -> None:
    """Evaluate every labelled project in the chosen set and print a Markdown table."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--set", default="held-out-2")
    ap.add_argument("--json", metavar="FILE", help="also write the metrics as JSON")
    args = ap.parse_args()
    work = Path(args.workdir or tempfile.mkdtemp(prefix="qready-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    rels = {r["name"]: r for r in json.loads((HERE / "releases.json").read_text())}
    rows = []
    for path in sorted((HERE / "labels").glob("*.json")):
        label = json.loads(path.read_text())
        if label["set"] != args.set:
            continue
        rel = rels[label["project"]]
        rows.append(evaluate(label, fetch(rel, work), rel.get("language", "")))
    print("| Project | Lang | Hits | TP | Mislabeled | FP | Miss | Indirect | Generic (out of reach) |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(
            f"| {r['project']} | {r['language']} | {r['hits']} | {r['tp']} | {r['mislabeled']} | {r['fp']} | {r['miss']} | "
            f"{r['indirect']} | {r['generic']} |"
        )
    by_lang: dict[str, list[dict]] = {}
    for r in rows:
        by_lang.setdefault(r["language"] or "none", []).append(r)
    out = {
        "set": args.set,
        "total": summarize(rows),
        "by_language": {k: summarize(v) for k, v in by_lang.items()},
        "projects": rows,
    }
    t = out["total"]
    print(
        f"\nTotal: precision {pct(t['precision'])} (strict {pct(t['strict_precision'])}), recall {pct(t['recall'])}, "
        f"recall incl. indirect {pct(t['recall_incl_indirect'])}; {t['generic']} generic calls out of reach"
    )
    for k, v in out["by_language"].items():
        print(
            f"  {k}: precision {pct(v['precision'])}, recall {pct(v['recall'])}, incl. indirect {pct(v['recall_incl_indirect'])}"
        )
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
