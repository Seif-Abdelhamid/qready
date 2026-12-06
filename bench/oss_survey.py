"""Scan popular open-source security/crypto projects with qready and summarize what they use.

Downloads each release tag tarball from GitHub (codeload), records its SHA-256, scans it, and writes
per-project counts. Reads public source code only.

    python bench/oss_survey.py bench/oss_projects.json out.json --workdir DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import urllib.request
from collections import Counter
from pathlib import Path

from qready.algorithms import BROKEN, HYBRID, SAFE, VULNERABLE
from qready.codescan import scan


def fetch(repo: str, tag: str, work: Path) -> tuple[Path, str] | None:
    tgz = work / (repo.replace("/", "__") + ".tgz")
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}"
    if not tgz.exists():
        try:
            # B310/S310: the URL is always https://codeload.github.com/...
            with urllib.request.urlopen(url, timeout=120) as r:  # nosec B310
                tgz.write_bytes(r.read())
        except Exception as exc:
            print(f"skip {repo}@{tag}: {exc}")
            return None
    digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    dest = work / repo.replace("/", "__")
    if not dest.exists():
        with tarfile.open(tgz) as tf:
            tf.extractall(dest, filter="data")
    return next(dest.iterdir()), digest


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("projects")
    ap.add_argument("out")
    ap.add_argument("--workdir", required=True)
    args = ap.parse_args()
    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)
    results = []
    for p in json.loads(Path(args.projects).read_text()):
        got = fetch(p["repo"], p["tag"], work)
        if not got:
            continue
        root, digest = got
        usages = [u for u in scan(root) if "test" not in u.path.lower() and "example" not in u.path.lower()]
        status = Counter(u.algo.status for u in usages)
        results.append(
            {
                **p,
                "sha256": digest,
                "call_sites": len(usages),
                "quantum_vulnerable": status[VULNERABLE],
                "classically_broken": status[BROKEN],
                "post_quantum": status[SAFE] + status[HYBRID],
                "algorithms": Counter(u.algo.name for u in usages).most_common(),
            }
        )
        pqc = status[SAFE] + status[HYBRID]
        print(f"{p['repo']}@{p['tag']}: {len(usages)} sites, vuln {status[VULNERABLE]}, broken {status[BROKEN]}, pqc {pqc}")
    Path(args.out).write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
