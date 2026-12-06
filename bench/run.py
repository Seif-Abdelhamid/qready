"""Download the pinned releases (GitHub tag tarballs), verify SHA-256, scan each with qready.

    python bench/run.py [--workdir DIR]

Prints call sites per project (all files and non-test files). The precision/recall numbers in
bench/RESULTS.md come from a manual review of every hit and a manual grep for missed APIs; this
script reproduces the hit lists that review started from.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from qready.codescan import scan

HERE = Path(__file__).resolve().parent


def fetch(rel: dict, work: Path) -> Path:
    tgz = work / f"{rel['name']}.tgz"
    if not tgz.exists():
        url = f"https://codeload.github.com/{rel['repo']}/tar.gz/refs/tags/{rel['tag']}"
        if not url.startswith("https://codeload.github.com/"):
            raise SystemExit(f"refusing non-GitHub URL {url}")
        # B310: the scheme and host are fixed to https://codeload.github.com/ by the check above
        with urllib.request.urlopen(url, timeout=60) as r:  # nosec B310
            tgz.write_bytes(r.read())
    digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    if digest != rel["sha256"]:
        raise SystemExit(f"{rel['name']}: sha256 {digest} != pinned {rel['sha256']}")
    dest = work / rel["name"]
    if not dest.exists():
        with tarfile.open(tgz) as tf:
            tf.extractall(dest, filter="data")
    return next(dest.iterdir())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=None)
    args = ap.parse_args()
    work = Path(args.workdir or tempfile.mkdtemp(prefix="qready-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    for rel in json.loads((HERE / "releases.json").read_text()):
        usages = scan(fetch(rel, work))
        non_test = [u for u in usages if "test" not in u.path.lower()]
        print(f"## {rel['name']} {rel['tag']} ({rel['set']}): {len(usages)} call sites, {len(non_test)} outside tests")
        for u in usages:
            print(f"  {u.path}:{u.line}  {u.algo.name:<14} {u.algo.status:<20} {u.api[:70]}")


if __name__ == "__main__":
    main()
